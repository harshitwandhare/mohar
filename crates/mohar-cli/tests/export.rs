//! `mohar export`: an evidence folder for a date range that `mohar verify` can check on its own.
#![allow(clippy::expect_used)]

use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use mohar_core::store::FileLog;
use mohar_core::{Action, Decision, Entry, Person, Verification};

fn mohar(dir: &Path, args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_mohar"))
        .arg("--dir")
        .arg(dir)
        .args(args)
        .output()
        .expect("run mohar")
}

fn temp_dir(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("mohar-export-{name}-{}", std::process::id()));
    let _ = fs::remove_dir_all(&dir);
    fs::create_dir_all(&dir).expect("mkdir");
    dir
}

fn text(o: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&o.stdout),
        String::from_utf8_lossy(&o.stderr)
    )
}

fn action(capability: &str, target: &str) -> Action {
    Action {
        capability: capability.to_string(),
        tool: "Edit".to_string(),
        target: target.to_string(),
        args_sha256: format!("{:0>64}", target.len()),
    }
}

fn entry(ts: &str, agent: &str, a: Action, result: &str, level: u8, by: &str) -> Entry {
    Entry {
        ts: ts.to_string(),
        agent_id: agent.to_string(),
        action: a,
        decision: Decision {
            result: result.to_string(),
            level,
            by: by.to_string(),
            review: false,
            to: if result == "escalate" {
                vec!["human:rev".to_string()]
            } else {
                Vec::new()
            },
        },
        person: None,
        verification: None,
    }
}

fn answer(ts: &str, agent: &str, a: Action, act: &str, wrong: bool) -> Entry {
    let mut e = entry(ts, agent, a, "allow", 0, "human");
    e.person = Some(Person {
        act: act.to_string(),
        by: "human:rev".to_string(),
        lesson: None,
        until: None,
        wrong,
    });
    e
}

const DAY1: &str = "2026-11-01T09:00:00.000Z";
const DAY2: &str = "2026-11-02T10:00:00.000Z";
const DAY3: &str = "2026-11-03T11:00:00.000Z";

/// Ten receipts over three days with a checkpoint after each day:
///
/// | seq | day | what |
/// |-----|-----|------|
/// | 0 | 1 | agent:a allowed on docs, level 1 |
/// | 1 | 1 | agent:a asks about src/lib.rs |
/// | 2 | 2 | human:rev approves it |
/// | 3 | 2 | agent:b asks about a target that starts with `=` |
/// | 4 | 2 | human:rev refuses it and marks it a mistake |
/// | 5 | 2 | agent:a allowed on src at level 2 |
/// | 6 | 2 | its tests fail |
/// | 7 | 2 | agent:a allowed on src at level 1 |
/// | 8 | 3 | agent:a asks about src/main.rs |
/// | 9 | 3 | human:rev approves it |
fn build(dir: &Path, strict: bool) {
    build_with(dir, strict, true);
}

/// [`build`], optionally without the checkpoint after day 1.
fn build_with(dir: &Path, strict: bool, day1_checkpoint: bool) {
    let mut log = if strict {
        FileLog::init_strict(dir)
    } else {
        FileLog::init(dir)
    }
    .expect("init");
    let docs = action("fs.edit.docs", "docs/a.md");
    let lib = action("fs.edit.src", "src/lib.rs");
    let formula = action("fs.edit.src", "=HYPERLINK(\"x\")");
    let main = action("fs.edit.src", "src/main.rs");
    log.append(entry(DAY1, "agent:a", docs, "allow", 1, "score"))
        .expect("0");
    log.append(entry(DAY1, "agent:a", lib.clone(), "escalate", 1, "score"))
        .expect("1");
    if day1_checkpoint {
        log.checkpoint(DAY1).expect("checkpoint 2");
    }
    log.append(answer(DAY2, "agent:a", lib.clone(), "approve", false))
        .expect("2");
    log.append(entry(
        DAY2,
        "agent:b",
        formula.clone(),
        "escalate",
        0,
        "score",
    ))
    .expect("3");
    log.append(answer(DAY2, "agent:b", formula, "refuse", true))
        .expect("4");
    log.append(entry(DAY2, "agent:a", lib.clone(), "allow", 2, "score"))
        .expect("5");
    let mut failed = entry(DAY2, "agent:a", lib.clone(), "allow", 2, "score");
    failed.verification = Some(Verification {
        evidence_sha256: "e".repeat(64),
        kind: "tests".to_string(),
        of: 5,
        result: "fail".to_string(),
        review_secs: None,
        reviewer: None,
    });
    log.append(failed).expect("6");
    log.append(entry(DAY2, "agent:a", lib, "allow", 1, "score"))
        .expect("7");
    log.checkpoint(DAY2).expect("checkpoint 8");
    log.append(entry(DAY3, "agent:a", main.clone(), "escalate", 1, "score"))
        .expect("8");
    log.append(answer(DAY3, "agent:a", main, "approve", false))
        .expect("9");
    log.checkpoint(DAY3).expect("checkpoint 10");
}

fn export(dir: &Path, from: &str, to: &str, out: &Path) -> Output {
    mohar(
        dir,
        &[
            "export",
            "--from",
            from,
            "--to",
            to,
            "--out",
            out.to_str().expect("utf8 path"),
        ],
    )
}

fn exported(name: &str, strict: bool) -> (PathBuf, PathBuf) {
    let base = temp_dir(name);
    let log = base.join("log");
    build(&log, strict);
    let out = base.join("evidence");
    let o = export(&log, "2026-11-02", "2026-11-02", &out);
    assert!(o.status.success(), "{}", text(&o));
    (log, out)
}

fn lines(path: &Path) -> Vec<String> {
    fs::read_to_string(path)
        .expect("read")
        .lines()
        .map(str::to_string)
        .collect()
}

fn receipts(out: &Path) -> Vec<serde_json::Value> {
    lines(&out.join("receipts.jsonl"))
        .iter()
        .map(|l| serde_json::from_str(l).expect("json"))
        .collect()
}

fn csv(out: &Path, name: &str) -> Vec<Vec<String>> {
    lines(&out.join(name))
        .iter()
        .map(|l| l.split(',').map(str::to_string).collect())
        .collect()
}

#[test]
fn the_folder_verifies_on_its_own_and_holds_no_secrets() {
    let (_, out) = exported("verifies", false);
    let mut names: Vec<String> = fs::read_dir(&out)
        .expect("list")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .collect();
    names.sort();
    assert_eq!(
        names,
        [
            "README.md",
            "approvals.csv",
            "checkpoints.jsonl",
            "failures.csv",
            "public.key",
            "receipts.jsonl",
            "segments"
        ]
    );
    // The slice runs from the checkpoint before the range to the one after it.
    let seqs: Vec<u64> = receipts(&out)
        .iter()
        .map(|r| r["seq"].as_u64().expect("seq"))
        .collect();
    assert_eq!(seqs, (2..8).collect::<Vec<_>>());
    let counts: Vec<u64> = lines(&out.join("checkpoints.jsonl"))
        .iter()
        .map(|l| {
            serde_json::from_str::<serde_json::Value>(l).expect("json")["count"]
                .as_u64()
                .expect("count")
        })
        .collect();
    assert_eq!(counts, [2, 8]);
    let plain = mohar(&out, &["verify"]);
    assert!(plain.status.success(), "{}", text(&plain));
    assert!(text(&plain).contains("receipts 2 to 7"), "{}", text(&plain));
    let from = mohar(&out, &["verify", "--from", "2"]);
    assert!(from.status.success(), "{}", text(&from));
    let readme = fs::read_to_string(out.join("README.md")).expect("readme");
    assert!(readme.contains("mohar verify --dir . --from 2"), "{readme}");
    assert!(readme.contains("not legal advice"), "{readme}");
    assert!(readme.contains("Articles 12 and 14"), "{readme}");
}

#[test]
fn changing_any_exported_receipt_fails_verify() {
    let (_, out) = exported("tamper", false);
    let original = lines(&out.join("receipts.jsonl"));
    for i in 0..original.len() {
        let mut changed = original.clone();
        changed[i] = changed[i].replacen("fs.edit", "fs.edlt", 1);
        assert_ne!(changed[i], original[i]);
        fs::write(out.join("receipts.jsonl"), changed.join("\n") + "\n").expect("write");
        let o = mohar(&out, &["verify"]);
        assert_eq!(o.status.code(), Some(1), "receipt {i}: {}", text(&o));
    }
    // Cutting the last receipt fails against the checkpoint that closes the range.
    fs::write(
        out.join("receipts.jsonl"),
        original[..original.len() - 1].join("\n") + "\n",
    )
    .expect("write");
    let o = mohar(&out, &["verify"]);
    assert_eq!(o.status.code(), Some(1), "{}", text(&o));
}

#[test]
fn the_tables_are_worked_out_from_the_receipts_in_range() {
    let (_, out) = exported("tables", false);
    let approvals = csv(&out, "approvals.csv");
    assert_eq!(
        approvals[0],
        [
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
            "marked_wrong"
        ]
    );
    // Seq 2 answers a question asked before the range, so the question's own columns stay empty.
    assert_eq!(
        approvals[1],
        [
            "",
            "",
            "agent:a",
            "fs.edit.src",
            "src/lib.rs",
            "",
            "approve",
            "human:rev",
            DAY2,
            "2",
            "no"
        ]
    );
    // A target an agent chose is never read as a spreadsheet formula.
    assert_eq!(approvals[2][4], "\"'=HYPERLINK(\"\"x\"\")\"");
    assert_eq!(
        approvals[2]
            .iter()
            .enumerate()
            .filter(|(i, _)| *i != 4)
            .map(|(_, c)| c.as_str())
            .collect::<Vec<_>>(),
        [
            "3",
            DAY2,
            "agent:b",
            "fs.edit.src",
            "human:rev",
            "refuse",
            "human:rev",
            DAY2,
            "4",
            "yes"
        ]
    );
    assert_eq!(approvals.len(), 3);

    let failures = csv(&out, "failures.csv");
    assert_eq!(
        failures[0],
        [
            "seq",
            "at",
            "agent",
            "capability",
            "target",
            "how",
            "level_before",
            "level_after",
            "after_seq"
        ]
    );
    assert_eq!(failures[1][0], "4");
    assert_eq!(failures[1][5], "refused by human:rev as a mistake");
    assert_eq!(&failures[1][6..], ["0", "", ""]);
    assert_eq!(
        failures[2],
        [
            "6",
            DAY2,
            "agent:a",
            "fs.edit.src",
            "src/lib.rs",
            "failed its tests check",
            "2",
            "1",
            "7"
        ]
    );
    assert_eq!(failures.len(), 3);

    // Every row points at a receipt in the folder and in range, and says what that receipt says.
    let by_seq: std::collections::HashMap<u64, serde_json::Value> = receipts(&out)
        .into_iter()
        .map(|r| (r["seq"].as_u64().expect("seq"), r))
        .collect();
    let check = |seq: &str, at: &str, agent: &str, cap: &str| {
        let r = &by_seq[&seq.parse::<u64>().expect("seq")];
        assert!(r["ts"].as_str().expect("ts").starts_with("2026-11-02"));
        assert_eq!(r["ts"], at);
        assert_eq!(r["agent"]["id"], agent);
        assert_eq!(r["action"]["capability"], cap);
    };
    for row in &approvals[1..] {
        if !row[0].is_empty() {
            check(&row[0], &row[1], &row[2], &row[3]);
            assert_eq!(
                by_seq[&row[0].parse::<u64>().expect("seq")]["decision"]["result"],
                "escalate"
            );
        }
        check(&row[9], &row[8], &row[2], &row[3]);
        assert_eq!(
            by_seq[&row[9].parse::<u64>().expect("seq")]["person"]["act"],
            row[6]
        );
    }
    for row in &failures[1..] {
        check(&row[0], &row[1], &row[2], &row[3]);
    }
    // Nothing from day 1 or day 3 is in a table.
    for name in ["approvals.csv", "failures.csv"] {
        let t = fs::read_to_string(out.join(name)).expect("read");
        assert!(
            !t.contains("2026-11-01") && !t.contains("2026-11-03"),
            "{t}"
        );
        assert!(
            !t.contains("src/main.rs") && !t.contains("docs/a.md"),
            "{t}"
        );
    }
}

#[test]
fn a_strict_log_exports_pseudonyms_and_never_its_identities() {
    let (log, out) = exported("strict", true);
    assert!(log.join("identities.jsonl").exists());
    assert!(!out.join("identities.jsonl").exists());
    assert!(!out.join("privacy.key").exists());
    for name in [
        "approvals.csv",
        "failures.csv",
        "receipts.jsonl",
        "README.md",
    ] {
        let t = fs::read_to_string(out.join(name)).expect("read");
        for clear in ["agent:a", "agent:b", "human:rev", "src/lib.rs"] {
            assert!(!t.contains(clear), "{name} names {clear}");
        }
    }
    assert_eq!(csv(&out, "approvals.csv").len(), 3);
    assert_eq!(csv(&out, "failures.csv").len(), 3);
    let o = mohar(&out, &["verify"]);
    assert!(o.status.success(), "{}", text(&o));
}

#[test]
fn the_policy_in_force_goes_with_it() {
    let base = temp_dir("policy");
    let log = base.join("log");
    build(&log, false);
    fs::write(log.join("policy.json"), "{\"capabilities\": {}}\n").expect("policy");
    let out = base.join("evidence");
    let o = export(&log, "2026-11-01", "2026-11-03", &out);
    assert!(o.status.success(), "{}", text(&o));
    assert_eq!(
        fs::read_to_string(out.join("policy.json")).expect("policy"),
        "{\"capabilities\": {}}\n"
    );
    // The whole log from receipt 0 needs no segments folder.
    assert!(!out.join("segments").exists());
    assert_eq!(receipts(&out).len(), 10);
    let o = mohar(&out, &["verify"]);
    assert!(o.status.success(), "{}", text(&o));
}

/// Nothing is written, not even a folder that's half done, and the reason is said.
fn refused(log: &Path, from: &str, to: &str, out: &Path, why: &str) {
    let o = export(log, from, to, out);
    assert_eq!(o.status.code(), Some(2), "{}", text(&o));
    assert!(text(&o).contains(why), "wanted {why:?}: {}", text(&o));
    let parent = out.parent().expect("parent");
    let left: Vec<String> = fs::read_dir(parent)
        .expect("list")
        .map(|e| e.expect("entry").file_name().to_string_lossy().into_owned())
        .filter(|n| n != "log" && n != "taken")
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

#[test]
fn it_fails_closed() {
    let base = temp_dir("closed");
    let log = base.join("log");
    build(&log, false);
    let out = base.join("evidence");
    refused(
        &log,
        "2026-11-02",
        "2026-11-01",
        &out,
        "--from is after --to",
    );
    refused(&log, "2026-02-30", "2026-11-01", &out, "not a date");
    refused(&log, "2026-11-2", "2026-11-02", &out, "not a date");
    refused(&log, "2026-12-01", "2026-12-31", &out, "no receipts dated");
    refused(&log, "2027-02-29", "2027-03-01", &out, "not a date");
    refused(&log, "2026-13-01", "2026-13-02", &out, "not a date");
    refused(&log, "2028-02-29", "2028-02-29", &out, "no receipts dated");
    fs::create_dir(base.join("taken")).expect("mkdir");
    refused(
        &log,
        "2026-11-02",
        "2026-11-02",
        &base.join("taken"),
        "already exists",
    );

    // A receipt no checkpoint covers yet.
    let mut l = FileLog::open(&log).expect("open");
    l.append(entry(
        DAY3,
        "agent:a",
        action("fs.edit.docs", "docs/b.md"),
        "allow",
        1,
        "score",
    ))
    .expect("10");
    drop(l);
    refused(&log, "2026-11-03", "2026-11-03", &out, "mohar checkpoint");
    // Day 2 is still covered.
    assert!(
        export(&log, "2026-11-02", "2026-11-02", &out)
            .status
            .success()
    );
    fs::remove_dir_all(&out).expect("rm");

    // A log that doesn't verify is never exported.
    let path = log.join("receipts.jsonl");
    let original = fs::read_to_string(&path).expect("read");
    fs::write(&path, original.replacen("docs/a.md", "docs/z.md", 1)).expect("write");
    refused(&log, "2026-11-02", "2026-11-02", &out, "does not verify");
    fs::write(&path, &original).expect("restore");
    let cps = log.join("checkpoints.jsonl");
    let cp = fs::read_to_string(&cps).expect("read");
    fs::write(&cps, cp.replacen("\"count\":8", "\"count\":7", 1)).expect("write");
    refused(&log, "2026-11-02", "2026-11-02", &out, "does not verify");
}

#[test]
fn receipts_kept_only_to_reach_a_checkpoint_stay_out_of_the_tables() {
    let base = temp_dir("margin");
    let log = base.join("log");
    build_with(&log, false, false);
    let out = base.join("evidence");
    let o = export(&log, "2026-11-02", "2026-11-02", &out);
    assert!(o.status.success(), "{}", text(&o));
    // Without a checkpoint after day 1 the slice starts at receipt 0, so day 1 is in the folder.
    assert_eq!(receipts(&out).len(), 8);
    assert!(!out.join("segments").exists());
    let readme = fs::read_to_string(out.join("README.md")).expect("readme");
    assert!(
        readme.contains("6 of them are dated in the range"),
        "{readme}"
    );
    // Day 1's question (seq 1) is outside the range, so seq 2 still answers a question from before it.
    let approvals = csv(&out, "approvals.csv");
    assert_eq!(approvals.len(), 3);
    assert_eq!(&approvals[1][..2], ["", ""]);
    assert_eq!(approvals[1][9], "2");
    let t = fs::read_to_string(out.join("approvals.csv")).expect("read");
    assert!(!t.contains("2026-11-01") && !t.contains("docs/a.md"), "{t}");
    assert_eq!(csv(&out, "failures.csv").len(), 3);
    let o = mohar(&out, &["verify"]);
    assert!(o.status.success(), "{}", text(&o));
}

#[test]
fn a_log_without_its_key_or_with_an_undated_receipt_is_not_exported() {
    let base = temp_dir("undated");
    let log = base.join("log");
    build(&log, false);
    let out = base.join("evidence");
    let key = fs::read_to_string(log.join("public.key")).expect("key");
    fs::remove_file(log.join("public.key")).expect("rm");
    refused(&log, "2026-11-02", "2026-11-02", &out, "public.key");
    fs::write(log.join("public.key"), "not a key\n").expect("write");
    refused(
        &log,
        "2026-11-02",
        "2026-11-02",
        &out,
        "is not an ed25519 public key",
    );
    fs::write(log.join("public.key"), key).expect("restore");
    let mut l = FileLog::open(&log).expect("open");
    let mut e = entry(
        DAY3,
        "agent:a",
        action("fs.edit.docs", "docs/b.md"),
        "allow",
        1,
        "score",
    );
    e.ts = "2026-11-03 11:00:00+02:00".to_string();
    l.append(e).expect("10");
    l.checkpoint(DAY3).expect("checkpoint 11");
    drop(l);
    refused(
        &log,
        "2026-11-02",
        "2026-11-02",
        &out,
        "receipt 10 has no UTC time",
    );
}
