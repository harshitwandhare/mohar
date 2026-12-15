//! Conformance vectors for spec/receipts-v1.md: logs that reach Level 2, logs that stop at Level 1 and
//! logs that reach no level, each with the level a verifier must report. `spec/vectors/check.py`
//! reads the same file and must agree on every case.
//!
//! Set MOHAR_WRITE_VECTORS=1 to rewrite spec/vectors/conformance-v1.json after an intentional change.
#![allow(clippy::expect_used)]

use std::path::PathBuf;

use ed25519_dalek::Signer;
use mohar_core::checkpoint::{Checkpoint, verify_checkpoints};
use mohar_core::store::{SignatureChecks, verify_dir};
use mohar_core::{
    Action, Decision, Entry, Log, Person, Receipt, SigningKey, Verification, canonical_bytes,
    parse_public_key, public_key_string, receipt_hash, verify,
};
use serde_json::{Value, json};

mod common;
use common::{SEED, entries, hex};

/// A second test-only seed, bytes 0x20..=0x3f: the key someone rewriting the log would use.
const OTHER_SEED: [u8; 32] = [
    32, 33, 34, 35, 36, 37, 38, 39, 40, 41, 42, 43, 44, 45, 46, 47, 48, 49, 50, 51, 52, 53, 54, 55,
    56, 57, 58, 59, 60, 61, 62, 63,
];

const GENESIS: &str = "sha256:0000000000000000000000000000000000000000000000000000000000000000";

fn key_string(seed: &[u8; 32]) -> String {
    public_key_string(&SigningKey::from_seed(seed).verifying_key())
}

fn signature(seed: &[u8; 32], msg: &[u8]) -> String {
    let sig = ed25519_dalek::SigningKey::from_bytes(seed).sign(msg);
    format!("ed25519:{}", hex(&sig.to_bytes()))
}

/// Sign a receipt again after an edit, the way someone holding `seed` could.
fn resign(r: &mut Receipt, seed: &[u8; 32]) {
    r.sig.clear();
    r.sig = signature(seed, &canonical_bytes(r).expect("canonical"));
}

/// Sign a checkpoint's content with `seed`, whatever key signed it before.
fn resign_checkpoint(c: &mut Checkpoint, seed: &[u8; 32]) {
    c.sig.clear();
    c.sig = signature(seed, &serde_jcs::to_vec(c).expect("canonical"));
}

/// The four receipts of v1.json signed with `seed`, and checkpoints after the second and the fourth.
fn log(seed: &[u8; 32]) -> (Vec<Receipt>, Vec<Checkpoint>) {
    let mut log = Log::new(SigningKey::from_seed(seed));
    let mut checkpoints = Vec::new();
    for (i, e) in entries().into_iter().enumerate() {
        log.append(e).expect("append");
        if i % 2 == 1 {
            checkpoints.push(
                log.checkpoint("2026-11-03T15:00:00.000Z")
                    .expect("checkpoint"),
            );
        }
    }
    (log.receipts().to_vec(), checkpoints)
}

/// [`log`] with a fifth receipt after the last checkpoint: a person extending a remediation plan on
/// the first decision's capability (spec 1.2.0).
fn person_log(seed: &[u8; 32]) -> (Vec<Receipt>, Vec<Checkpoint>) {
    let (receipts, checkpoints) = log(seed);
    let mut log = Log::new(SigningKey::from_seed(seed));
    for e in entries() {
        log.append(e).expect("append");
    }
    log.append(Entry {
        ts: "2026-11-03T16:02:44.108Z".into(),
        agent_id: receipts[0].agent.id.clone(),
        action: Action {
            capability: "fs.edit.tests".into(),
            tool: "mohar".into(),
            target: String::new(),
            args_sha256: "5d1c0e7a".into(),
        },
        decision: Decision {
            result: "allow".into(),
            level: 0,
            by: "human".into(),
            review: false,
            to: Vec::new(),
        },
        verification: None,
        person: Some(Person {
            act: "extend".into(),
            by: "human:7f3a09c2".into(),
            lesson: None,
            until: Some(1_796_000_000),
            wrong: false,
        }),
    })
    .expect("append");
    (log.receipts().to_vec(), checkpoints)
}

/// [`person_log`] with a sixth receipt: a person withdrawing a lesson (spec 1.11.0). `lesson` points at
/// the outcome in receipt 3; Levels 1 and 2 don't check what it points to, the daemon does.
fn withdrawn_log(seed: &[u8; 32]) -> (Vec<Receipt>, Vec<Checkpoint>) {
    let (receipts, checkpoints) = person_log(seed);
    let mut log = Log::new(SigningKey::from_seed(seed));
    for r in &receipts {
        log.append(Entry {
            ts: r.ts.clone(),
            agent_id: r.agent.id.clone(),
            action: r.action.clone(),
            decision: r.decision.clone(),
            verification: r.verification.clone(),
            person: r.person.clone(),
        })
        .expect("append");
    }
    log.append(Entry {
        ts: "2026-12-05T10:41:07.233Z".into(),
        agent_id: receipts[0].agent.id.clone(),
        action: Action {
            capability: receipts[0].action.capability.clone(),
            tool: "mohar".into(),
            target: String::new(),
            args_sha256: "e40b7c19".into(),
        },
        decision: Decision {
            result: "allow".into(),
            level: 0,
            by: "human".into(),
            review: false,
            to: Vec::new(),
        },
        verification: None,
        person: Some(Person {
            act: "withdraw".into(),
            by: "human:7f3a09c2".into(),
            lesson: Some(receipt_hash(&receipts[3]).expect("hash")),
            until: None,
            wrong: false,
        }),
    })
    .expect("append");
    (log.receipts().to_vec(), checkpoints)
}

/// [`person_log`] with a sixth receipt: an escalation that names the two people it was routed to,
/// then a seventh, one of them refusing it (spec 1.4.0).
fn routed_log(seed: &[u8; 32]) -> (Vec<Receipt>, Vec<Checkpoint>) {
    let (receipts, checkpoints) = person_log(seed);
    let mut log = Log::new(SigningKey::from_seed(seed));
    for r in &receipts {
        log.append(Entry {
            ts: r.ts.clone(),
            agent_id: r.agent.id.clone(),
            action: r.action.clone(),
            decision: r.decision.clone(),
            verification: r.verification.clone(),
            person: r.person.clone(),
        })
        .expect("append");
    }
    let action = Action {
        capability: "db.migrate".into(),
        tool: "Bash".into(),
        target: "migrate up".into(),
        args_sha256: "9b0e41c2".into(),
    };
    log.append(Entry {
        ts: "2026-11-03T16:05:10.512Z".into(),
        agent_id: receipts[0].agent.id.clone(),
        action: action.clone(),
        decision: Decision {
            result: "escalate".into(),
            level: 0,
            by: "score".into(),
            review: false,
            to: vec!["human:1c9e44d0".into(), "human:7f3a09c2".into()],
        },
        verification: None,
        person: None,
    })
    .expect("append");
    log.append(Entry {
        ts: "2026-11-03T16:07:31.004Z".into(),
        agent_id: receipts[0].agent.id.clone(),
        action,
        decision: Decision {
            result: "allow".into(),
            level: 0,
            by: "human".into(),
            review: false,
            to: Vec::new(),
        },
        verification: None,
        person: Some(Person {
            act: "refuse".into(),
            by: "human:7f3a09c2".into(),
            lesson: None,
            until: None,
            wrong: false,
        }),
    })
    .expect("append");
    (log.receipts().to_vec(), checkpoints)
}

/// [`routed_log`] with a decision and a person's verdict on it, naming the reviewer and the seconds
/// they spent (spec 1.5.0).
fn reviewed_log(seed: &[u8; 32]) -> (Vec<Receipt>, Vec<Checkpoint>) {
    let (receipts, checkpoints) = routed_log(seed);
    let mut log = Log::new(SigningKey::from_seed(seed));
    for r in &receipts {
        log.append(Entry {
            ts: r.ts.clone(),
            agent_id: r.agent.id.clone(),
            action: r.action.clone(),
            decision: r.decision.clone(),
            verification: r.verification.clone(),
            person: r.person.clone(),
        })
        .expect("append");
    }
    let action = Action {
        capability: "fs.edit.docs".into(),
        tool: "Edit".into(),
        target: "docs/design.md".into(),
        args_sha256: "e4a1c09b".into(),
    };
    let decision = Decision {
        result: "escalate".into(),
        level: 0,
        by: "score".into(),
        review: false,
        to: Vec::new(),
    };
    let of = log
        .append(Entry {
            ts: "2026-11-03T16:10:02.771Z".into(),
            agent_id: receipts[0].agent.id.clone(),
            action: action.clone(),
            decision: decision.clone(),
            verification: None,
            person: None,
        })
        .expect("append")
        .seq;
    log.append(Entry {
        ts: "2026-11-03T16:14:40.090Z".into(),
        agent_id: receipts[0].agent.id.clone(),
        action,
        decision,
        verification: Some(Verification {
            evidence_sha256: "3f9d22e1".into(),
            kind: "human".into(),
            of,
            result: "pass".into(),
            review_secs: Some(214),
            reviewer: Some("human:1c9e44d0".into()),
        }),
        person: None,
    })
    .expect("append");
    (log.receipts().to_vec(), checkpoints)
}

/// [`reviewed_log`] with a decision a model answered yes to for the one person it names (spec 1.6.0).
fn predicted_log(seed: &[u8; 32]) -> (Vec<Receipt>, Vec<Checkpoint>) {
    let (receipts, checkpoints) = reviewed_log(seed);
    let mut log = Log::new(SigningKey::from_seed(seed));
    for r in &receipts {
        log.append(Entry {
            ts: r.ts.clone(),
            agent_id: r.agent.id.clone(),
            action: r.action.clone(),
            decision: r.decision.clone(),
            verification: r.verification.clone(),
            person: r.person.clone(),
        })
        .expect("append");
    }
    log.append(Entry {
        ts: "2026-11-05T09:12:44.318Z".into(),
        agent_id: receipts[0].agent.id.clone(),
        action: Action {
            capability: "fs.edit.docs".into(),
            tool: "Edit".into(),
            target: "docs/guide/install.md".into(),
            args_sha256: "5c0d7a93".into(),
        },
        decision: Decision {
            result: "allow".into(),
            level: 0,
            by: "predicted".into(),
            review: false,
            to: vec!["human:1c9e44d0".into()],
        },
        verification: None,
        person: None,
    })
    .expect("append");
    (log.receipts().to_vec(), checkpoints)
}

/// [`predicted_log`] with a request held because the person it would have gone to was full (spec 1.7.0).
fn held_log(seed: &[u8; 32]) -> (Vec<Receipt>, Vec<Checkpoint>) {
    let (receipts, checkpoints) = predicted_log(seed);
    let mut log = Log::new(SigningKey::from_seed(seed));
    for r in &receipts {
        log.append(Entry {
            ts: r.ts.clone(),
            agent_id: r.agent.id.clone(),
            action: r.action.clone(),
            decision: r.decision.clone(),
            verification: r.verification.clone(),
            person: r.person.clone(),
        })
        .expect("append");
    }
    log.append(Entry {
        ts: "2026-11-06T16:40:03.905Z".into(),
        agent_id: receipts[0].agent.id.clone(),
        action: Action {
            capability: "fs.edit.docs".into(),
            tool: "Edit".into(),
            target: "docs/guide/upgrade.md".into(),
            args_sha256: "a17f02c6".into(),
        },
        decision: Decision {
            result: "deny".into(),
            level: 0,
            by: "budget".into(),
            review: false,
            to: vec!["human:1c9e44d0".into()],
        },
        verification: None,
        person: None,
    })
    .expect("append");
    (log.receipts().to_vec(), checkpoints)
}

/// [`held_log`] with an accept by one reviewer and a second person's re-check of it (spec 1.8.0).
fn rechecked_log(seed: &[u8; 32]) -> (Vec<Receipt>, Vec<Checkpoint>) {
    let (receipts, checkpoints) = held_log(seed);
    let mut log = Log::new(SigningKey::from_seed(seed));
    for r in &receipts {
        log.append(Entry {
            ts: r.ts.clone(),
            agent_id: r.agent.id.clone(),
            action: r.action.clone(),
            decision: r.decision.clone(),
            verification: r.verification.clone(),
            person: r.person.clone(),
        })
        .expect("append");
    }
    let first = &receipts[0];
    let accept = log
        .append(Entry {
            ts: "2026-11-07T18:02:11.204Z".into(),
            agent_id: first.agent.id.clone(),
            action: first.action.clone(),
            decision: first.decision.clone(),
            verification: Some(Verification {
                evidence_sha256: "5b0e7d2a".into(),
                kind: "human".into(),
                of: first.seq,
                result: "pass".into(),
                review_secs: Some(41),
                reviewer: Some("human:1c9e44d0".into()),
            }),
            person: None,
        })
        .expect("append")
        .seq;
    log.append(Entry {
        ts: "2026-11-07T18:30:45.877Z".into(),
        agent_id: first.agent.id.clone(),
        action: first.action.clone(),
        decision: first.decision.clone(),
        verification: Some(Verification {
            evidence_sha256: "c3d81f60".into(),
            kind: "recheck".into(),
            of: accept,
            result: "pass".into(),
            review_secs: Some(95),
            reviewer: Some("human:7f3a09c2".into()),
        }),
        person: None,
    })
    .expect("append");
    (log.receipts().to_vec(), checkpoints)
}

fn case(
    name: &str,
    about: &str,
    expect_level: u8,
    log_key: &[u8; 32],
    pinned_key: Option<&[u8; 32]>,
    receipts: &[Receipt],
    published: &[Checkpoint],
) -> Value {
    json!({
        "name": name,
        "about": about,
        "expect_level": expect_level,
        "log_key": key_string(log_key),
        "pinned_key": pinned_key.map(key_string),
        "receipts": receipts,
        "published_checkpoints": published,
    })
}

fn cases() -> Vec<Value> {
    let (good, checkpoints) = log(&SEED);
    let (other, other_checkpoints) = log(&OTHER_SEED);
    let a = &SEED;
    let b = &OTHER_SEED;

    let mut bad_sig = good.clone();
    // Flip the last hex digit of a signature: still well formed, no longer valid.
    let last = bad_sig[1].sig.pop().expect("sig");
    bad_sig[1].sig.push(if last == '0' { '1' } else { '0' });

    let mut edited = good.clone();
    edited[1].action.target = "release".into();

    let mut broken_link = good.clone();
    broken_link[2].prev = GENESIS.into();
    resign(&mut broken_link[2], a);

    let removed: Vec<Receipt> = [0, 1, 3].iter().map(|&i| good[i].clone()).collect();

    let mut uppercase = good.clone();
    uppercase[3].sig = uppercase[3]
        .sig
        .to_uppercase()
        .replace("ED25519:", "ed25519:");

    let mut unknown_version = good.clone();
    unknown_version[0].v = 2;
    resign(&mut unknown_version[0], a);
    for i in 1..unknown_version.len() {
        unknown_version[i].prev = receipt_hash(&unknown_version[i - 1]).expect("hash");
        resign(&mut unknown_version[i], a);
    }

    let mut rewritten_last = good.clone();
    if let Some(v) = rewritten_last[3].verification.as_mut() {
        v.result = "fail".into();
    }
    resign(&mut rewritten_last[3], a);

    let empty = Log::new(SigningKey::from_seed(a))
        .checkpoint("2026-11-03T13:00:00.000Z")
        .expect("checkpoint");

    let mut forged = checkpoints.clone();
    resign_checkpoint(&mut forged[1], b);

    let mut out = vec![
        case(
            "level-2",
            "Every receipt verifies against the pinned key, and the log still holds what both published checkpoints vouched for.",
            2,
            a,
            Some(a),
            &good,
            &checkpoints,
        ),
        case(
            "no-published-checkpoints",
            "A sound chain with a pinned key, but nothing outside the machine says how long the log was.",
            1,
            a,
            Some(a),
            &good,
            &[],
        ),
        case(
            "no-pinned-key",
            "A sound chain and published checkpoints, but the only key is the one in the log directory.",
            1,
            a,
            None,
            &good,
            &checkpoints,
        ),
        case(
            "tail-deleted",
            "The last two receipts were removed. What is left verifies, but a published checkpoint vouched for four.",
            1,
            a,
            Some(a),
            &good[..2],
            &checkpoints,
        ),
        case(
            "rewritten-with-another-key",
            "The log and its checkpoints were signed again with a different key, which replaced public.key. It verifies on its own terms, not against the pinned key.",
            1,
            b,
            Some(a),
            &other,
            &other_checkpoints,
        ),
        case(
            "rewritten-after-an-empty-checkpoint",
            "The log was signed again with a different key. The only published checkpoint is the pinned key's, from when the log was empty, so it vouches for nothing; the receipts still have to verify against the pinned key.",
            1,
            b,
            Some(a),
            &other,
            std::slice::from_ref(&empty),
        ),
        case(
            "checkpoint-from-another-key",
            "The latest published checkpoint was signed by a key other than the pinned one.",
            1,
            a,
            Some(a),
            &good,
            &forged,
        ),
        case(
            "last-receipt-rewritten",
            "The key holder changed the last outcome from pass to fail and signed it again. The chain verifies, but the receipt at the published head is not the one signed for.",
            1,
            a,
            Some(a),
            &rewritten_last,
            &checkpoints,
        ),
        case(
            "bad-signature",
            "The signature on receipt 1 has one hex digit changed.",
            0,
            a,
            Some(a),
            &bad_sig,
            &checkpoints,
        ),
        case(
            "edited-without-signing",
            "Receipt 1's target was changed and its old signature kept.",
            0,
            a,
            Some(a),
            &edited,
            &checkpoints,
        ),
        case(
            "broken-link",
            "Receipt 2 names the genesis hash as prev and is signed with the right key.",
            0,
            a,
            Some(a),
            &broken_link,
            &checkpoints,
        ),
        case(
            "receipt-removed",
            "Receipt 2 was removed from the middle, so the receipt at position 2 says seq 3.",
            0,
            a,
            Some(a),
            &removed,
            &checkpoints,
        ),
        case(
            "uppercase-hex-signature",
            "Receipt 3's signature is written in uppercase hex. The bytes are the same, but only lowercase is accepted, so each receipt has one encoding.",
            0,
            a,
            Some(a),
            &uppercase,
            &checkpoints,
        ),
        case(
            "unknown-version",
            "Receipt 0 says v 2, and the chain is rebuilt and signed after it.",
            0,
            a,
            Some(a),
            &unknown_version,
            &checkpoints,
        ),
        unsigned_field(&good, &checkpoints, "approved_by", json!("human:7f3a09c2")),
        unsigned_field(&good, &checkpoints, "verification", Value::Null),
        unsigned_field(
            &good,
            &checkpoints,
            "decision",
            json!({"by": "gate", "level": 0, "result": "escalate", "review": false}),
        ),
    ];
    out.extend(segment_cases(&good, &checkpoints));
    out.extend(person_cases());
    out.extend(routed_cases());
    out.extend(reviewed_cases());
    out.extend(predicted_cases());
    out.extend(held_cases());
    out.extend(timed_out_cases());
    out.extend(rechecked_cases());
    out.extend(refused_wrong_cases());
    out.push(past_the_safe_range_case(&good, &checkpoints));
    out
}

/// Spec 1.12.0: receipt 3's `verification.of` becomes 2^53 and the receipt is signed again over its
/// plain JSON with sorted keys, as a writer that skips the range rule would. Some RFC 8785 libraries
/// still write 2^53, since it survives a round trip through a float, so only the range rule fails it.
fn past_the_safe_range_case(good: &[Receipt], checkpoints: &[Checkpoint]) -> Value {
    let mut c = case(
        "integer-past-the-safe-range",
        "Receipt 3's verification.of is 2^53, one past the largest integer a receipt may hold, and it is signed with the log's key over its JSON with sorted keys and no spaces. The published checkpoint covers only receipts 0 and 1.",
        0,
        &SEED,
        Some(&SEED),
        good,
        &checkpoints[..1],
    );
    let r = c["receipts"][3].as_object_mut().expect("receipt");
    r["verification"]["of"] = json!(1u64 << 53);
    r.remove("sig");
    let msg = serde_json::to_vec(&r).expect("json");
    r.insert("sig".into(), json!(signature(&SEED, &msg)));
    c
}

/// Spec 1.8.0: a second person's re-check of an accept, and the ways to alter it.
fn rechecked_cases() -> Vec<Value> {
    let (good, checkpoints) = rechecked_log(&SEED);
    let changed = |name: &str, about: &str, key: &str, value: Value| {
        let mut c = case(name, about, 0, &SEED, Some(&SEED), &good, &checkpoints);
        c["receipts"][12]["verification"][key] = value;
        c
    };
    vec![
        case(
            "recheck-of-an-accept",
            "Receipt 11 is a reviewer's accept and receipt 12 is another person's re-check of it.",
            2,
            &SEED,
            Some(&SEED),
            &good,
            &checkpoints,
        ),
        changed(
            "recheck-pointed-elsewhere",
            "Receipt 12's of is changed to another receipt after it was signed.",
            "of",
            json!(10),
        ),
        changed(
            "recheck-turned-into-human-outcome",
            "Receipt 12's kind is changed from recheck to human after it was signed.",
            "kind",
            json!("human"),
        ),
        changed(
            "recheck-reviewer-swapped",
            "Receipt 12 names the first reviewer as the re-checker after it was signed.",
            "reviewer",
            json!("human:1c9e44d0"),
        ),
    ]
}

/// Spec 1.5.0: a person's verdict that names the reviewer and their time, and the ways to alter them.
fn reviewed_cases() -> Vec<Value> {
    let (good, checkpoints) = reviewed_log(&SEED);
    let changed = |name: &str, about: &str, key: &str, value: Value| {
        let mut c = case(name, about, 0, &SEED, Some(&SEED), &good, &checkpoints);
        c["receipts"][8]["verification"][key] = value;
        c
    };
    vec![
        case(
            "human-outcome-names-reviewer",
            "Receipt 8 is a person's verdict on decision 7, naming who reviewed it and the seconds they spent.",
            2,
            &SEED,
            Some(&SEED),
            &good,
            &checkpoints,
        ),
        changed(
            "null-reviewer-added",
            "Receipt 8's \"reviewer\" is replaced by null after it was signed.",
            "reviewer",
            Value::Null,
        ),
        changed(
            "reviewer-swapped",
            "Receipt 8 names a different reviewer after it was signed.",
            "reviewer",
            json!("human:00000000"),
        ),
        changed(
            "review-time-shortened",
            "Receipt 8's review_secs is lowered after it was signed.",
            "review_secs",
            json!(3),
        ),
    ]
}

/// Spec 1.6.0: a predicted answer that names whose answer it was, and the ways to alter that.
fn predicted_cases() -> Vec<Value> {
    let (good, checkpoints) = predicted_log(&SEED);
    let changed = |name: &str, about: &str, value: Option<Value>| {
        let mut c = case(name, about, 0, &SEED, Some(&SEED), &good, &checkpoints);
        let decision = c["receipts"][9]["decision"]
            .as_object_mut()
            .expect("decision");
        match value {
            Some(v) => decision.insert("to".into(), v),
            None => decision.remove("to"),
        };
        c
    };
    vec![
        case(
            "predicted-answer-names-person",
            "Receipt 9 was allowed by a model answering for one person, whom its decision names.",
            2,
            &SEED,
            Some(&SEED),
            &good,
            &checkpoints,
        ),
        changed(
            "predicted-person-swapped",
            "Receipt 9 names someone else as the person whose answer was predicted after it was signed.",
            Some(json!(["human:7f3a09c2"])),
        ),
        changed(
            "predicted-person-dropped",
            "Receipt 9's \"to\" is removed after it was signed, hiding whose answer was predicted.",
            None,
        ),
    ]
}

/// [`held_log`] with a question denied because nobody on the chain answered in time (spec 1.9.0).
fn timed_out_log(seed: &[u8; 32]) -> (Vec<Receipt>, Vec<Checkpoint>) {
    let (receipts, checkpoints) = held_log(seed);
    let mut log = Log::new(SigningKey::from_seed(seed));
    for r in &receipts {
        log.append(Entry {
            ts: r.ts.clone(),
            agent_id: r.agent.id.clone(),
            action: r.action.clone(),
            decision: r.decision.clone(),
            verification: r.verification.clone(),
            person: r.person.clone(),
        })
        .expect("append");
    }
    log.append(Entry {
        ts: "2026-11-07T09:12:41.220Z".into(),
        agent_id: receipts[0].agent.id.clone(),
        action: Action {
            capability: "fs.edit.docs".into(),
            tool: "Edit".into(),
            target: "docs/guide/upgrade.md".into(),
            args_sha256: "a17f02c6".into(),
        },
        decision: Decision {
            result: "deny".into(),
            level: 0,
            by: "timeout".into(),
            review: false,
            to: Vec::new(),
        },
        verification: None,
        person: None,
    })
    .expect("append");
    (log.receipts().to_vec(), checkpoints)
}

/// [`timed_out_log`] with an escalation (receipt 12) that the person asked refuses and says was wrong
/// (receipt 13, spec 1.10.0).
fn refused_wrong_log(seed: &[u8; 32]) -> (Vec<Receipt>, Vec<Checkpoint>) {
    let (receipts, checkpoints) = timed_out_log(seed);
    let mut log = Log::new(SigningKey::from_seed(seed));
    for r in &receipts {
        log.append(Entry {
            ts: r.ts.clone(),
            agent_id: r.agent.id.clone(),
            action: r.action.clone(),
            decision: r.decision.clone(),
            verification: r.verification.clone(),
            person: r.person.clone(),
        })
        .expect("append");
    }
    let action = Action {
        capability: "db.migrate".into(),
        tool: "Bash".into(),
        target: "migrate down --all".into(),
        args_sha256: "5e2c90d1".into(),
    };
    log.append(Entry {
        ts: "2026-11-14T15:20:03.118Z".into(),
        agent_id: receipts[0].agent.id.clone(),
        action: action.clone(),
        decision: Decision {
            result: "escalate".into(),
            level: 0,
            by: "score".into(),
            review: false,
            to: vec!["human:7f3a09c2".into()],
        },
        verification: None,
        person: None,
    })
    .expect("append");
    log.append(Entry {
        ts: "2026-11-14T15:21:47.640Z".into(),
        agent_id: receipts[0].agent.id.clone(),
        action,
        decision: Decision {
            result: "allow".into(),
            level: 0,
            by: "human".into(),
            review: false,
            to: Vec::new(),
        },
        verification: None,
        person: Some(Person {
            act: "refuse".into(),
            by: "human:7f3a09c2".into(),
            lesson: None,
            until: None,
            wrong: true,
        }),
    })
    .expect("append");
    (log.receipts().to_vec(), checkpoints)
}

/// Spec 1.10.0: a refusal that says the action was wrong, and the ways to alter that.
fn refused_wrong_cases() -> Vec<Value> {
    let (good, checkpoints) = refused_wrong_log(&SEED);
    let changed = |name: &str, about: &str, value: Option<Value>| {
        let mut c = case(name, about, 0, &SEED, Some(&SEED), &good, &checkpoints);
        let person = c["receipts"][13]["person"].as_object_mut().expect("person");
        match value {
            Some(v) => person.insert("wrong".into(), v),
            None => person.remove("wrong"),
        };
        c
    };
    // Receipt 6 of the routed log is a refusal signed without "wrong", so only the parser can catch this.
    let (routed, routed_checkpoints) = routed_log(&SEED);
    let mut plain = case(
        "wrong-false-added",
        "Receipt 6 is a refusal signed without \"wrong\"; \"wrong\": false is added after. wrong is written only when true, so this is a second spelling a parser that reads it as absent would let through unsigned.",
        0,
        &SEED,
        Some(&SEED),
        &routed,
        &routed_checkpoints,
    );
    plain["receipts"][6]["person"]["wrong"] = json!(false);
    vec![
        case(
            "refusal-says-wrong",
            "Receipt 12 is an escalation; receipt 13 is the person asked refusing it and saying the action itself was wrong.",
            2,
            &SEED,
            Some(&SEED),
            &good,
            &checkpoints,
        ),
        changed(
            "wrong-removed",
            "Receipt 13's \"wrong\" is removed after it was signed, so the refusal would no longer count against the agent.",
            None,
        ),
        changed(
            "wrong-not-true",
            "Receipt 13's \"wrong\" is a string after it was signed.",
            Some(json!("yes")),
        ),
        plain,
    ]
}

/// Spec 1.9.0: a question nobody answered in time, and the ways to alter that.
fn timed_out_cases() -> Vec<Value> {
    let (good, checkpoints) = timed_out_log(&SEED);
    let changed = |name: &str, about: &str, key: &str, value: Value| {
        let mut c = case(name, about, 0, &SEED, Some(&SEED), &good, &checkpoints);
        c["receipts"][11]["decision"][key] = value;
        c
    };
    vec![
        case(
            "timed-out-question-denied",
            "Receipt 11 was denied because everyone on the chain had their time and nobody answered.",
            2,
            &SEED,
            Some(&SEED),
            &good,
            &checkpoints,
        ),
        changed(
            "timed-out-turned-into-allow",
            "Receipt 11's result is changed to allow after it was signed.",
            "result",
            json!("allow"),
        ),
        changed(
            "timed-out-blamed-on-a-gate",
            "Receipt 11 says a gate stopped it after it was signed.",
            "by",
            json!("gate"),
        ),
    ]
}

/// Spec 1.7.0: a request held for a full budget, naming who was full, and the ways to alter that.
fn held_cases() -> Vec<Value> {
    let (good, checkpoints) = held_log(&SEED);
    let changed = |name: &str, about: &str, key: &str, value: Value| {
        let mut c = case(name, about, 0, &SEED, Some(&SEED), &good, &checkpoints);
        c["receipts"][10]["decision"][key] = value;
        c
    };
    vec![
        case(
            "held-request-names-who-was-full",
            "Receipt 10 was held because the person it would have gone to had used up their hourly budget.",
            2,
            &SEED,
            Some(&SEED),
            &good,
            &checkpoints,
        ),
        changed(
            "held-person-swapped",
            "Receipt 10 names someone else as the person who was full after it was signed.",
            "to",
            json!(["human:7f3a09c2"]),
        ),
        changed(
            "held-turned-into-allow",
            "Receipt 10's result is changed to allow after it was signed.",
            "result",
            json!("allow"),
        ),
    ]
}

/// Spec 1.4.0: an escalation that names who was asked, a refusal, and the ways to alter the list.
fn routed_cases() -> Vec<Value> {
    let (good, checkpoints) = routed_log(&SEED);
    let changed = |name: &str, about: &str, value: Value| {
        let mut c = case(name, about, 0, &SEED, Some(&SEED), &good, &checkpoints);
        c["receipts"][5]["decision"]["to"] = value;
        c
    };
    vec![
        case(
            "escalation-names-approvers",
            "Receipt 5 is an escalation whose decision names the two people it was routed to; receipt 6 records one of them refusing it.",
            2,
            &SEED,
            Some(&SEED),
            &good,
            &checkpoints,
        ),
        {
            let mut c = case(
                "empty-to-added",
                "Receipt 6 was signed without \"to\"; an empty list is added after. An empty list is written by leaving the key out, so this is a second spelling a parser that reads it as absent would let through unsigned.",
                0,
                &SEED,
                Some(&SEED),
                &good,
                &checkpoints,
            );
            c["receipts"][6]["decision"]["to"] = json!([]);
            c
        },
        changed(
            "approver-swapped",
            "Receipt 5's \"to\" names someone else after it was signed.",
            json!(["human:1c9e44d0", "human:00000000"]),
        ),
        changed(
            "to-not-a-list",
            "Receipt 5's \"to\" is a string, not a list of strings.",
            json!("human:7f3a09c2"),
        ),
    ]
}

/// Spec 1.2.0: a receipt recording what a person did, and the ways to sneak a field into one.
fn person_cases() -> Vec<Value> {
    let (good, checkpoints) = person_log(&SEED);
    let added = |name: &str, about: &str, at: &[&str], value: Value| {
        let mut c = case(name, about, 0, &SEED, Some(&SEED), &good, &checkpoints);
        let mut target = &mut c["receipts"][4];
        for key in &at[..at.len() - 1] {
            target = &mut target[*key];
        }
        target[at[at.len() - 1]] = value;
        c
    };
    let (withdrawn, withdrawn_checkpoints) = withdrawn_log(&SEED);
    vec![
        case(
            "withdraw-receipt",
            "Receipt 5 records a person withdrawing a lesson: act withdraw, with lesson set to an outcome receipt's hash (spec 1.11.0).",
            2,
            &SEED,
            Some(&SEED),
            &withdrawn,
            &withdrawn_checkpoints,
        ),
        case(
            "person-receipt",
            "Receipt 4 records a person extending a remediation plan: a person object, no verification, decision by human and tool mohar.",
            2,
            &SEED,
            Some(&SEED),
            &good,
            &checkpoints,
        ),
        added(
            "null-person-added",
            "Receipt 4 says \"person\": null in place of the person object it was signed with.",
            &["person"],
            Value::Null,
        ),
        added(
            "null-lesson-added",
            "Receipt 4's person object says \"lesson\": null, added after it was signed. Absent optional fields are left out, never written as null.",
            &["person", "lesson"],
            Value::Null,
        ),
        added(
            "unsigned-person-field-added",
            "Receipt 4's person object carries a field the format doesn't define, added after it was signed.",
            &["person", "note"],
            json!("approved in standup"),
        ),
    ]
}

/// The 20-digit name of a segment whose first receipt is `start`.
fn seg(start: u64) -> String {
    format!("{start:020}.jsonl")
}

/// A rotated log (spec section 7): `segments` are (file name, receipts) under segments/, `receipts` is
/// receipts.jsonl, `local` is the log's own checkpoints.jsonl.
#[allow(clippy::too_many_arguments)]
fn segmented(
    name: &str,
    about: &str,
    expect_level: u8,
    segments: &[(String, &[Receipt])],
    receipts: &[Receipt],
    local: &[Checkpoint],
    published: &[Checkpoint],
) -> Value {
    let mut c = case(
        name,
        about,
        expect_level,
        &SEED,
        Some(&SEED),
        receipts,
        published,
    );
    c["segments"] = segments
        .iter()
        .map(|(n, r)| json!({"name": n, "receipts": r}))
        .collect();
    c["local_checkpoints"] = json!(local);
    c
}

/// `good` has four receipts; `checkpoints` vouch for 2 and 4 of them.
fn segment_cases(good: &[Receipt], checkpoints: &[Checkpoint]) -> Vec<Value> {
    let (c2, c4) = (&checkpoints[0], &checkpoints[1]);
    let mut conflicting = c2.clone();
    conflicting.head = receipt_hash(&good[0]).expect("hash");
    resign_checkpoint(&mut conflicting, &SEED);
    vec![
        segmented(
            "segments-pinned-and-published",
            "Receipts 0 and 1 were closed into a segment behind the checkpoint at 2; receipts.jsonl holds 2 and 3. The chain runs on across the files.",
            2,
            &[(seg(0), &good[..2])],
            &good[2..],
            &[c2.clone(), c4.clone()],
            std::slice::from_ref(c4),
        ),
        segmented(
            "segments-all-archived",
            "Every closed segment was archived, so receipts.jsonl alone remains. It starts at its first receipt, 2, where a signed checkpoint vouches for the log.",
            2,
            &[],
            &good[2..],
            &[c2.clone(), c4.clone()],
            std::slice::from_ref(c4),
        ),
        segmented(
            "segments-oldest-archived-without-checkpoint",
            "Every closed segment was archived and no checkpoint vouches for the log at 2, where what remains starts.",
            0,
            &[],
            &good[2..],
            std::slice::from_ref(c4),
            std::slice::from_ref(c4),
        ),
        segmented(
            "segment-not-closed",
            "The segment ends after 2 receipts but no checkpoint has count 2.",
            0,
            &[(seg(0), &good[..2])],
            &good[2..],
            std::slice::from_ref(c4),
            std::slice::from_ref(c4),
        ),
        segmented(
            "segment-missing-between",
            "The segment holding receipt 2 is gone: the one before ends at 2, the next is named 3.",
            0,
            &[(seg(0), &good[..2]), (seg(3), &good[3..])],
            &[],
            &[c2.clone(), c4.clone()],
            std::slice::from_ref(c4),
        ),
        segmented(
            "segment-named-at-the-wrong-start",
            "The receipts run on unbroken, but the second segment is named 3 while the first ends at 2, so its name and its content disagree.",
            0,
            &[(seg(0), &good[..2]), (seg(3), &good[2..])],
            &[],
            &[c2.clone(), c4.clone()],
            std::slice::from_ref(c4),
        ),
        segmented(
            "segments-conflicting-checkpoints",
            "Every closed segment was archived, and two checkpoints signed with the log's key vouch for different heads at 2, where what remains starts.",
            0,
            &[],
            &good[2..],
            &[c2.clone(), conflicting.clone(), c4.clone()],
            std::slice::from_ref(c4),
        ),
        segmented(
            "segment-misnamed",
            "The segment is named 0.jsonl instead of 20 digits, so a verifier can't tell where it sits.",
            0,
            &[("0.jsonl".to_string(), &good[..2])],
            &good[2..],
            &[c2.clone(), c4.clone()],
            std::slice::from_ref(c4),
        ),
    ]
}

/// A key added to receipt 1 after it was signed. A key the format doesn't define, or an optional one
/// spelled out as false or null, would ride along under a signature that never covered it, so each fails.
fn unsigned_field(
    good: &[Receipt],
    checkpoints: &[Checkpoint],
    field: &str,
    value: Value,
) -> Value {
    let (name, about) = match field {
        "verification" => (
            "null-verification-added",
            "Receipt 1 says \"verification\": null, added after it was signed. Absent optional fields are left out, never written as null.",
        ),
        "decision" => (
            "false-review-added",
            "Receipt 1's decision says \"review\": false, added after it was signed. review is written only when true.",
        ),
        _ => (
            "unsigned-field-added",
            "Receipt 1 carries a field the format doesn't define, added after it was signed.",
        ),
    };
    let mut c = case(name, about, 0, &SEED, Some(&SEED), good, checkpoints);
    c["receipts"][1][field] = value;
    c
}

/// The level a log reaches, worked out with the Rust verifier.
fn level(case: &Value) -> u8 {
    if case.get("segments").is_some() {
        return level_on_disk(case);
    }
    let Ok(receipts) = serde_json::from_value::<Vec<Receipt>>(case["receipts"].clone()) else {
        return 0;
    };
    let Some(log_key) = case["log_key"].as_str().and_then(parse_public_key) else {
        return 0;
    };
    if verify(&receipts, &log_key).is_err() {
        return 0;
    }
    let Some(pinned) = case["pinned_key"].as_str().and_then(parse_public_key) else {
        return 1;
    };
    let Ok(published) =
        serde_json::from_value::<Vec<Checkpoint>>(case["published_checkpoints"].clone())
    else {
        return 1;
    };
    if verify(&receipts, &pinned).is_err()
        || published.is_empty()
        || verify_checkpoints(&published, &receipts, &pinned).is_err()
    {
        return 1;
    }
    2
}

/// Write a rotated case out as a log directory and verify it the way `mohar verify` does.
fn level_on_disk(case: &Value) -> u8 {
    let dir = std::env::temp_dir().join(format!(
        "mohar-conf-{}-{}",
        case["name"].as_str().expect("name"),
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("segments")).expect("mkdir");
    let lines = |v: &Value| -> String {
        v.as_array()
            .expect("array")
            .iter()
            .map(|x| {
                x.to_string()
                    + "
"
            })
            .collect()
    };
    for s in case["segments"].as_array().expect("segments") {
        let name = s["name"].as_str().expect("name");
        std::fs::write(dir.join("segments").join(name), lines(&s["receipts"])).expect("segment");
    }
    std::fs::write(dir.join("receipts.jsonl"), lines(&case["receipts"])).expect("receipts");
    std::fs::write(
        dir.join("checkpoints.jsonl"),
        lines(&case["local_checkpoints"]),
    )
    .expect("local");
    std::fs::write(
        dir.join("published.jsonl"),
        lines(&case["published_checkpoints"]),
    )
    .expect("published");
    let key = |k: &str| case[k].as_str().and_then(parse_public_key);
    let Some(log_key) = key("log_key") else {
        return 0;
    };
    if verify_dir(&dir, &[], &log_key, SignatureChecks::Every, None).is_err() {
        return 0;
    }
    let Some(pinned) = key("pinned_key") else {
        return 1;
    };
    let published = dir.join("published.jsonl");
    let none_published = case["published_checkpoints"]
        .as_array()
        .is_none_or(|a| a.is_empty());
    if none_published
        || verify_dir(&dir, &[&published], &pinned, SignatureChecks::Every, None).is_err()
    {
        return 1;
    }
    2
}

fn build() -> Value {
    json!({
        "format": "mohar receipts v1 conformance",
        "spec": "spec/receipts-v1.md, spec version 1.12.0",
        "notes": "Seeds are bytes 0x00..0x1f (the log's key) and 0x20..0x3f (another key), for testing only. Each case is a log: log_key is public.key in the log directory, pinned_key is the key the verifier was given some other way (null if none), published_checkpoints were kept outside the machine. A rotated log also has segments (file name under segments/ and its receipts, oldest first) and local_checkpoints (checkpoints.jsonl in the log directory); receipts is then receipts.jsonl. A verifier must report expect_level. Level 3 has no cases yet.",
        "cases": cases(),
    })
}

fn path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../spec/vectors/conformance-v1.json")
}

#[test]
fn conformance_vectors_match_the_published_file() {
    let built = serde_json::to_string_pretty(&build()).expect("json") + "\n";
    if std::env::var_os("MOHAR_WRITE_VECTORS").is_some() {
        std::fs::write(path(), &built).expect("write");
    }
    let published = std::fs::read_to_string(path())
        .expect("spec/vectors/conformance-v1.json is missing; run with MOHAR_WRITE_VECTORS=1");
    assert_eq!(
        published.replace("\r\n", "\n"),
        built,
        "conformance vectors drifted from the implementation"
    );
}

#[test]
fn the_rust_verifier_reaches_the_expected_level_on_every_case() {
    let v: Value =
        serde_json::from_str(&std::fs::read_to_string(path()).expect("read")).expect("parse");
    let cases = v["cases"].as_array().expect("cases");
    for c in cases {
        assert_eq!(
            Some(u64::from(level(c))),
            c["expect_level"].as_u64(),
            "case {}",
            c["name"]
        );
    }
    for want in 0..=2 {
        assert!(
            cases.iter().any(|c| c["expect_level"] == want),
            "no case expects level {want}"
        );
    }
}
