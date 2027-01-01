//! `mohar export`: an evidence folder for a date range. It holds a slice of the chain that starts and
//! ends at signed checkpoints, so `mohar verify` can check it with nothing else, plus two tables
//! worked out from the receipts dated in the range: who answered each escalated action, and every
//! failure with the agent it counts against.

use std::collections::HashMap;
use std::fmt::Write as _;
use std::fs;
use std::path::{Path, PathBuf};

use mohar_core::store::{SignatureChecks, for_each_log_receipt, read_checkpoints, verify_dir};
use mohar_core::{Receipt, action_sha256, parse_public_key};

/// What to export and where.
pub struct Request<'a> {
    /// The log directory.
    pub dir: &'a Path,
    /// First day, `YYYY-MM-DD` in UTC.
    pub from: &'a str,
    /// Last day, inclusive.
    pub to: &'a str,
    /// The folder to create. It must not exist yet.
    pub out: &'a Path,
    /// Leave out receipts from this seq on, as if the log ended there. `mohar dashboard` passes the
    /// count of the checkpoint it just had the daemon sign, so receipts written while the folder is
    /// built can't leave the range without a closing checkpoint.
    pub upto: Option<u64>,
}

/// What was written, for the line `mohar export` prints.
pub struct Written {
    /// Receipts in the folder, the range plus the checkpoints' margins.
    pub receipts: u64,
    /// Receipts dated in the range.
    pub in_range: usize,
}

/// Write the folder, or nothing. Any doubt (a log or checkpoint that doesn't verify, a receipt whose
/// time can't be read, a range no checkpoint closes yet) stops the export before the folder exists.
pub fn run(req: &Request) -> Result<Written, String> {
    if !is_date(req.from) || !is_date(req.to) {
        return Err(
            "--from and --to take a day as YYYY-MM-DD, and one of them is not a date".into(),
        );
    }
    if req.from > req.to {
        return Err("--from is after --to".into());
    }
    if req.out.exists() {
        return Err(format!("{} already exists", req.out.display()));
    }
    let key_path = req.dir.join("public.key");
    let key_text =
        fs::read_to_string(&key_path).map_err(|e| format!("{}: {e}", key_path.display()))?;
    let key = parse_public_key(&key_text)
        .ok_or_else(|| format!("{} is not an ed25519 public key", key_path.display()))?;
    verify_dir(req.dir, &[], &key, SignatureChecks::Every, None)
        .map_err(|e| format!("the log does not verify, so nothing was exported: {e}"))?;

    let cp_path = req.dir.join("checkpoints.jsonl");
    let checkpoints = if cp_path.exists() {
        read_checkpoints(&cp_path).map_err(|e| e.to_string())?
    } else {
        Vec::new()
    };

    // Which receipts are dated in the range. A receipt without a readable UTC time can't be placed,
    // so it stops the export.
    let mut bad_ts = None;
    let (mut first, mut last) = (None::<u64>, None::<u64>);
    let held = |seq: u64| req.upto.is_none_or(|u| seq < u);
    for_each_log_receipt(req.dir, |r| match day(&r.ts) {
        _ if !held(r.seq) => {}
        Some(d) if (req.from..=req.to).contains(&d) => {
            first.get_or_insert(r.seq);
            last = Some(r.seq);
        }
        Some(_) => {}
        None => {
            bad_ts.get_or_insert(r.seq);
        }
    })
    .map_err(|e| e.to_string())?;
    if let Some(seq) = bad_ts {
        return Err(format!("receipt {seq} has no UTC time to date it by"));
    }
    let (Some(first), Some(last)) = (first, last) else {
        return Err(format!("no receipts dated {} to {}", req.from, req.to));
    };
    // The slice starts at the last checkpoint at or before the range (or at receipt 0) and ends at
    // the first checkpoint after it, so cutting or changing anything in it fails verification.
    let start = checkpoints
        .iter()
        .map(|c| c.count)
        .filter(|&c| c <= first)
        .max()
        .unwrap_or(0);
    let Some(end) = checkpoints
        .iter()
        .map(|c| c.count)
        .filter(|&c| c > last)
        .min()
    else {
        return Err(format!(
            "no checkpoint covers receipt {last} yet. Run `mohar checkpoint`, then export again"
        ));
    };

    let mut slice = Vec::new();
    for_each_log_receipt(req.dir, |r| {
        if (start..end).contains(&r.seq) {
            slice.push(r);
        }
    })
    .map_err(|e| e.to_string())?;
    // verify_dir has already checked the chain; this guards the slice itself.
    if slice.first().map(|r| r.seq) != Some(start) || slice.len() as u64 != end - start {
        return Err(format!(
            "the log does not hold receipts {start} to {}",
            end - 1
        ));
    }
    let in_range: Vec<&Receipt> = slice
        .iter()
        .filter(|r| day(&r.ts).is_some_and(|d| (req.from..=req.to).contains(&d)))
        .collect();

    let mut receipts = String::new();
    for r in &slice {
        receipts.push_str(&serde_json::to_string(r).map_err(|e| e.to_string())?);
        receipts.push('\n');
    }
    let mut cps = String::new();
    for c in checkpoints
        .iter()
        .filter(|c| (start..=end).contains(&c.count))
    {
        cps.push_str(&serde_json::to_string(c).map_err(|e| e.to_string())?);
        cps.push('\n');
    }
    let policy = match fs::read_to_string(req.dir.join("policy.json")) {
        Ok(p) => Some(p),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(e) => return Err(format!("policy.json: {e}")),
    };
    // Read from the files, not by opening the log: a running daemon holds the writer lock.
    let strict = req.dir.join("privacy.key").exists();
    let readme = readme(
        req,
        (start, end),
        (first, last, in_range.len()),
        policy.is_some(),
        strict,
    );

    // Built beside the target and renamed into place only once it verifies.
    let parent = req
        .out
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    let name = req
        .out
        .file_name()
        .ok_or_else(|| format!("{} names no folder", req.out.display()))?;
    let tmp = parent.join(format!(
        ".{}.partial-{}",
        name.to_string_lossy(),
        std::process::id()
    ));
    let built = (|| -> Result<(), String> {
        let w = |n: &str, body: &str| -> Result<(), String> {
            fs::write(tmp.join(n), body).map_err(|e| format!("{n}: {e}"))
        };
        fs::create_dir(&tmp).map_err(|e| format!("{}: {e}", tmp.display()))?;
        w("public.key", &key_text)?;
        w("receipts.jsonl", &receipts)?;
        w("checkpoints.jsonl", &cps)?;
        w("approvals.csv", &approvals(&in_range))?;
        w("failures.csv", &failures(&in_range))?;
        w("README.md", &readme)?;
        if let Some(p) = &policy {
            w("policy.json", p)?;
        }
        if start > 0 {
            // An empty segments folder tells `mohar verify` the older receipts were archived, so a
            // plain verify starts at the first receipt here (and needs a checkpoint there).
            fs::create_dir(tmp.join("segments")).map_err(|e| format!("segments: {e}"))?;
        }
        let from = (start > 0).then_some(start);
        verify_dir(&tmp, &[], &key, SignatureChecks::Every, from)
            .map_err(|e| format!("the exported folder does not verify: {e}"))?;
        fs::rename(&tmp, req.out).map_err(|e| format!("{}: {e}", req.out.display()))
    })();
    if built.is_err() {
        // Best effort: what is left is a hidden folder that never verified.
        let _ = fs::remove_dir_all(&tmp);
    }
    built?;
    Ok(Written {
        receipts: end - start,
        in_range: in_range.len(),
    })
}

/// The output folder, made absolute against the working directory for messages.
pub fn shown(out: &Path) -> PathBuf {
    std::path::absolute(out).unwrap_or_else(|_| out.to_path_buf())
}

/// The folder as one tar file (POSIX ustar), every entry under `name/`, for a download. Only what
/// `run` writes can be in it: files and the one empty `segments` folder, nothing nested deeper.
pub fn tar(folder: &Path, name: &str) -> Result<Vec<u8>, String> {
    let mut entries: Vec<(String, Option<Vec<u8>>)> = vec![(format!("{name}/"), None)];
    let mut listed = fs::read_dir(folder)
        .map_err(|e| format!("{}: {e}", folder.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("{}: {e}", folder.display()))?;
    listed.sort_by_key(|e| e.file_name());
    for e in listed {
        let file = e.file_name().to_string_lossy().into_owned();
        let kind = e.file_type().map_err(|err| format!("{file}: {err}"))?;
        if kind.is_dir() {
            entries.push((format!("{name}/{file}/"), None));
        } else if kind.is_file() {
            let body = fs::read(e.path()).map_err(|err| format!("{file}: {err}"))?;
            entries.push((format!("{name}/{file}"), Some(body)));
        } else {
            return Err(format!("{file} is neither a file nor a folder"));
        }
    }
    let mtime = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    let mut out = Vec::new();
    for (path, body) in &entries {
        if path.len() >= 100 || !path.is_ascii() {
            return Err(format!("{path} is too long a name for a tar file"));
        }
        let size = body.as_ref().map_or(0, Vec::len);
        let mut h = [0u8; 512];
        let mut put = |at: usize, field: &[u8]| h[at..at + field.len()].copy_from_slice(field);
        put(0, path.as_bytes());
        put(
            100,
            if body.is_some() {
                b"0000644\0"
            } else {
                b"0000755\0"
            },
        );
        put(108, b"0000000\0");
        put(116, b"0000000\0");
        put(124, format!("{size:011o}\0").as_bytes());
        put(136, format!("{mtime:011o}\0").as_bytes());
        put(148, b"        ");
        put(156, if body.is_some() { b"0" } else { b"5" });
        put(257, b"ustar\0");
        put(263, b"00");
        let sum: u32 = h.iter().map(|&b| u32::from(b)).sum();
        h[148..156].copy_from_slice(format!("{sum:06o}\0 ").as_bytes());
        out.extend_from_slice(&h);
        if let Some(body) = body {
            out.extend_from_slice(body);
            out.resize(out.len().next_multiple_of(512), 0);
        }
    }
    // Two empty blocks end the archive.
    out.resize(out.len() + 1024, 0);
    Ok(out)
}

pub(crate) fn is_date(s: &str) -> bool {
    let b = s.as_bytes();
    if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
        return false;
    }
    let num = |r: std::ops::Range<usize>| {
        b[r.clone()]
            .iter()
            .all(u8::is_ascii_digit)
            .then(|| s[r].parse::<u32>().ok())
            .flatten()
    };
    let (Some(y), Some(m), Some(d)) = (num(0..4), num(5..7), num(8..10)) else {
        return false;
    };
    let leap = (y % 4 == 0 && y % 100 != 0) || y % 400 == 0;
    let days = match m {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 if leap => 29,
        2 => 28,
        _ => return false,
    };
    (1..=days).contains(&d)
}

/// The UTC day of a receipt time such as `2026-11-02T10:00:00.000Z`; `None` when it isn't one.
fn day(ts: &str) -> Option<&str> {
    let d = ts.get(..10)?;
    (is_date(d) && ts.as_bytes().get(10) == Some(&b'T') && ts.ends_with('Z')).then_some(d)
}

/// One CSV cell. Agents choose targets, so a cell that a spreadsheet would run as a formula gets a
/// leading apostrophe, as OWASP advises for CSV exports.
fn cell(s: &str) -> String {
    let s = if s.starts_with(['=', '+', '-', '@', '\t', '\r']) {
        format!("'{s}")
    } else {
        s.to_string()
    };
    if s.contains([',', '"', '\n', '\r']) {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s
    }
}

fn row(out: &mut String, cells: &[&str]) {
    let line: Vec<String> = cells.iter().map(|c| cell(c)).collect();
    out.push_str(&line.join(","));
    out.push('\n');
}

fn is_decision(r: &Receipt) -> bool {
    r.person.is_none() && r.verification.is_none()
}

fn is_answer(r: &Receipt) -> bool {
    r.person
        .as_ref()
        .is_some_and(|p| p.act == "approve" || p.act == "refuse")
}

/// One row per escalation dated in the range and per answer to one, in log order. An answer is
/// matched to the latest open escalation in the range by the same agent for the same action; an
/// answer to a question asked before the range gets a row of its own with the question's columns empty.
fn approvals(in_range: &[&Receipt]) -> String {
    let mut out = String::new();
    row(
        &mut out,
        &[
            "escalation_seq",
            "asked_at",
            "agent",
            "capability",
            "target",
            "asked",
            "answer",
            "answered_by",
            "answered_at",
            "answer_seq",
            "marked_wrong",
        ],
    );
    struct Row<'r> {
        // The escalation, or the answer when the question was asked before the range.
        any: &'r Receipt,
        asked: Option<&'r Receipt>,
        answer: Option<&'r Receipt>,
    }
    let mut rows: Vec<Row> = Vec::new();
    let mut open: HashMap<(String, String), Vec<usize>> = HashMap::new();
    for &r in in_range {
        let key = (r.agent.id.clone(), action_sha256(&r.action));
        if is_decision(r) && r.decision.result == "escalate" {
            open.entry(key).or_default().push(rows.len());
            rows.push(Row {
                any: r,
                asked: Some(r),
                answer: None,
            });
        } else if is_answer(r) {
            match open.get_mut(&key).and_then(Vec::pop) {
                Some(i) => rows[i].answer = Some(r),
                None => rows.push(Row {
                    any: r,
                    asked: None,
                    answer: Some(r),
                }),
            }
        }
    }
    for Row { any, asked, answer } in rows {
        let seq = |r: Option<&Receipt>| r.map(|r| r.seq.to_string()).unwrap_or_default();
        let person = answer.and_then(|a| a.person.as_ref());
        row(
            &mut out,
            &[
                &seq(asked),
                asked.map_or("", |r| &r.ts),
                &any.agent.id,
                &any.action.capability,
                &any.action.target,
                &asked.map(|r| r.decision.to.join(" ")).unwrap_or_default(),
                person.map_or("open at the end of the range", |p| &p.act),
                person.map_or("", |p| &p.by),
                answer.map_or("", |r| &r.ts),
                &seq(answer),
                match person {
                    Some(p) if p.act == "refuse" && p.wrong => "yes",
                    Some(_) => "no",
                    None => "",
                },
            ],
        );
    }
    out
}

/// Every failure dated in the range: an outcome a verifier failed, or a refusal the person marked a
/// mistake. Levels are those on the agent's decisions for that capability just before and just
/// after it, among the receipts in the range; empty where the range has none.
fn failures(in_range: &[&Receipt]) -> String {
    let mut out = String::new();
    row(
        &mut out,
        &[
            "seq",
            "at",
            "agent",
            "capability",
            "target",
            "how",
            "level_before",
            "level_after",
            "after_seq",
        ],
    );
    for (i, &r) in in_range.iter().enumerate() {
        let how = match (&r.verification, &r.person) {
            (Some(v), _) if v.result == "fail" => format!("failed its {} check", v.kind),
            (_, Some(p)) if p.act == "refuse" && p.wrong => {
                format!("refused by {} as a mistake", p.by)
            }
            _ => continue,
        };
        let same = |o: &&&Receipt| {
            is_decision(o) && o.agent.id == r.agent.id && o.action.capability == r.action.capability
        };
        let before = in_range[..i].iter().rev().find(same);
        let after = in_range[i + 1..].iter().find(same);
        let level =
            |o: Option<&&Receipt>| o.map(|o| o.decision.level.to_string()).unwrap_or_default();
        let (b, a) = (level(before), level(after));
        row(
            &mut out,
            &[
                &r.seq.to_string(),
                &r.ts,
                &r.agent.id,
                &r.action.capability,
                &r.action.target,
                &how,
                &b,
                &a,
                &after.map(|o| o.seq.to_string()).unwrap_or_default(),
            ],
        );
    }
    out
}

/// The folder's README. `slice` is the first receipt and the end of the slice; `range` is
/// the first and last receipt dated in the range and how many are.
fn readme(
    req: &Request,
    (start, end): (u64, u64),
    (first, last, in_range): (u64, u64, usize),
    policy: bool,
    strict: bool,
) -> String {
    let verify = if start > 0 {
        format!("mohar verify --dir . --from {start}")
    } else {
        "mohar verify --dir .".to_string()
    };
    let mut s = format!(
        "# Mohar evidence, {from} to {to}\n\n\
         Written by `mohar export` at {now}. Days are UTC.\n\n\
         This folder is evidence toward record-keeping and human oversight under Articles 12 and 14 \
         of the EU AI Act. It is not legal advice, and it does not show compliance on its own.\n\n\
         ## What is here\n\n\
         - `receipts.jsonl`: receipts {start} to {last_held}, each signed and holding the hash of the \
         one before. {in_range} of them are dated in the range (the first is {first}, the last is \
         {last}).{margin}\n\
         - `checkpoints.jsonl`: the signed checkpoints in that stretch, up to the one at {end} \
         receipts. That last one signs the hash of receipt {last_held}, so a receipt cut from the end or changed anywhere \
         fails verification.\n\
         - `public.key`: the key the receipts and checkpoints were signed with.\n\
         - `approvals.csv`: every escalated action dated in the range, who it went to, and who \
         approved or refused it and when. An answer to a question asked before the range has the \
         question's columns empty.\n\
         - `failures.csv`: every outcome a verifier failed and every refusal marked a mistake, dated \
         in the range, with the agent's level on that capability just before and just after.\n",
        from = req.from,
        to = req.to,
        now = crate::now_rfc3339(),
        last_held = end - 1,
        margin = if in_range as u64 == end - start {
            ""
        } else {
            " The others are there so the slice starts and ends at a signed checkpoint."
        },
    );
    s.push_str(if policy {
        "- `policy.json`: the policy file in the log directory when this was written.\n"
    } else {
        "\nThe log directory had no `policy.json`, so the built-in policy applied.\n"
    });
    if strict {
        s.push_str(
            "\nThe log is in strict privacy mode. Agents, targets and people appear as the same \
             pseudonyms the receipts hold. The mapping back to names stays with the log's owner \
             and is not in this folder.\n",
        );
    }
    let _ = write!(
        s,
        "\n## How to check it\n\n\
         With the `mohar` command line, in this folder:\n\n\
         ```\n{verify}\n```\n\n\
         It should print `ok`, with receipts {start} to {last_held} and every checkpoint in the \
         folder verified. To \
         check against checkpoints published outside the log, add `--checkpoints <file or git:clone>`. \
         Spreadsheet cells that would start with `=`, `+`, `-` or `@` begin with an apostrophe, so a \
         spreadsheet shows them as text.\n",
        last_held = end - 1,
    );
    s
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use mohar_core::store::FileLog;
    use mohar_core::{Action, Decision, Entry};

    fn temp(name: &str) -> PathBuf {
        let dir =
            std::env::temp_dir().join(format!("mohar-export-unit-{name}-{}", std::process::id()));
        let _ = fs::remove_dir_all(&dir);
        fs::create_dir_all(&dir).expect("mkdir");
        dir
    }

    fn entry(target: &str) -> Entry {
        Entry {
            ts: "2026-11-02T10:00:00.000Z".to_string(),
            agent_id: "agent:a".to_string(),
            action: Action {
                capability: "fs.edit.src".to_string(),
                tool: "Edit".to_string(),
                target: target.to_string(),
                args_sha256: "0".repeat(64),
            },
            decision: Decision {
                result: "allow".to_string(),
                level: 1,
                by: "score".to_string(),
                review: false,
                to: Vec::new(),
            },
            person: None,
            verification: None,
        }
    }

    #[test]
    fn receipts_after_upto_are_left_out_as_if_the_log_ended_there() {
        let base = temp("upto");
        let dir = base.join("log");
        let mut log = FileLog::init(&dir).expect("init");
        log.append(entry("a")).expect("0");
        log.append(entry("b")).expect("1");
        log.checkpoint("2026-11-02T10:00:01.000Z")
            .expect("checkpoint 2");
        // Written after the checkpoint, the same day, as a running daemon would.
        log.append(entry("c")).expect("2");
        drop(log);
        let (all, upto) = (base.join("all"), base.join("upto"));
        let req = |out, upto| Request {
            dir: &dir,
            from: "2026-11-02",
            to: "2026-11-02",
            out,
            upto,
        };
        let err = run(&req(&all, None)).err().expect("no checkpoint after 2");
        assert!(err.contains("no checkpoint covers receipt 2"), "{err}");
        assert!(!all.exists());
        let w = run(&req(&upto, Some(2))).expect("export up to the checkpoint");
        assert_eq!((w.receipts, w.in_range), (2, 2));
        let held = fs::read_to_string(base.join("upto/receipts.jsonl")).expect("receipts");
        assert_eq!(held.lines().count(), 2);
    }

    #[test]
    fn the_tar_holds_every_file_under_one_folder_with_valid_headers() {
        let base = temp("tar");
        let folder = base.join("f");
        fs::create_dir_all(folder.join("segments")).expect("mkdir");
        fs::write(folder.join("b.txt"), "second\n").expect("b");
        fs::write(folder.join("a.txt"), vec![b'x'; 513]).expect("a");
        let t = tar(&folder, "ev").expect("tar");
        assert_eq!(t.len() % 512, 0);
        let mut at = 0;
        let mut seen = Vec::new();
        loop {
            let h = &t[at..at + 512];
            if h.iter().all(|&b| b == 0) {
                break;
            }
            let field = |r: std::ops::Range<usize>| {
                std::str::from_utf8(&h[r])
                    .expect("ascii")
                    .trim_end_matches(['\0', ' '])
                    .to_string()
            };
            let mut blank = h.to_vec();
            blank[148..156].copy_from_slice(b"        ");
            let sum: u32 = blank.iter().map(|&b| u32::from(b)).sum();
            assert_eq!(
                u32::from_str_radix(&field(148..156), 8).expect("octal"),
                sum
            );
            assert_eq!(field(257..263), "ustar");
            let size = usize::from_str_radix(&field(124..136), 8).expect("size");
            let body = t[at + 512..at + 512 + size].to_vec();
            seen.push((field(0..100), field(156..157), body));
            at += 512 + size.next_multiple_of(512);
        }
        assert_eq!(&t[at..], &[0u8; 1024][..], "two empty blocks end it");
        let names: Vec<(&str, &str)> = seen
            .iter()
            .map(|(n, k, _)| (n.as_str(), k.as_str()))
            .collect();
        assert_eq!(
            names,
            [
                ("ev/", "5"),
                ("ev/a.txt", "0"),
                ("ev/b.txt", "0"),
                ("ev/segments/", "5")
            ]
        );
        assert_eq!(seen[1].2, vec![b'x'; 513]);
        assert_eq!(seen[2].2, b"second\n");
        assert!(
            tar(&folder, &"n".repeat(95)).is_err(),
            "a name past 99 bytes is refused"
        );
    }
}
