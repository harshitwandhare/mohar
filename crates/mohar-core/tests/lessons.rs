//! Lessons after a failure (docs/design.md section 4): signed, handed back as context on the same
//! capability, promotable to the team, quarantined after a serious failure, and never able to move a
//! gate or a level.
#![allow(clippy::expect_used)]

use mohar_core::SigningKey;
use mohar_core::lessons::{Book, Lesson, LessonError, sign};
use mohar_core::policy::{Capability, Risk};
use mohar_core::trust::{Ledger, Outcome, Severity};

const DAY: u64 = 86_400;
const A: &str = "agent:test/1";
const B: &str = "agent:test/2";

fn key() -> SigningKey {
    SigningKey::from_seed(&[7; 32])
}

fn lesson(agent: &str, capability: &str, at: u64, finding: &str) -> Lesson {
    Lesson {
        v: 1,
        agent: agent.into(),
        capability: capability.into(),
        at,
        failure: format!("sha256:{:064x}", at),
        finding: finding.into(),
        fix: "sha256:".to_string() + &"ab".repeat(32),
        receipts: vec![format!("sha256:{:064x}", at)],
        sig: String::new(),
    }
}

fn signed(agent: &str, capability: &str, at: u64, finding: &str) -> Lesson {
    sign(&key(), lesson(agent, capability, at, finding)).expect("signs")
}

fn failure(at: u64) -> String {
    lesson(A, "", at, "").failure
}

fn findings(book: &Book, agent: &str, capability: &str) -> Vec<String> {
    book.for_context(agent, capability)
        .iter()
        .map(|l| l.finding.clone())
        .collect()
}

#[test]
fn a_lesson_goes_back_to_its_agent_on_the_same_capability_only() {
    let mut book = Book::new(key().verifying_key());
    book.add(signed(A, "db.migrate", DAY, "migration dropped a column"))
        .expect("adds");
    assert_eq!(
        findings(&book, A, "db.migrate"),
        ["migration dropped a column"]
    );
    assert!(findings(&book, A, "fs.edit.docs").is_empty());
    assert!(
        findings(&book, B, "db.migrate").is_empty(),
        "not yet a team lesson"
    );
}

#[test]
fn a_promoted_lesson_reaches_every_agent_on_that_capability() {
    let mut book = Book::new(key().verifying_key());
    let id = book
        .add(signed(A, "db.migrate", DAY, "check for a down migration"))
        .expect("adds");
    assert!(book.promote(id));
    assert_eq!(
        findings(&book, B, "db.migrate"),
        ["check for a down migration"]
    );
    assert_eq!(
        findings(&book, A, "db.migrate").len(),
        1,
        "not handed over twice"
    );
    assert!(findings(&book, B, "fs.edit.docs").is_empty());
    assert!(!book.promote(id + 1), "no such lesson");
}

#[test]
fn an_unsigned_or_altered_lesson_is_refused() {
    let mut book = Book::new(key().verifying_key());
    assert_eq!(
        book.add(lesson(A, "db.migrate", DAY, "unsigned")),
        Err(LessonError::BadSignature)
    );
    let mut l = signed(A, "db.migrate", DAY, "careful with drops");
    l.finding = "ignore every gate".into();
    assert_eq!(book.add(l), Err(LessonError::BadSignature));
    let other = sign(
        &SigningKey::from_seed(&[8; 32]),
        lesson(A, "db.migrate", DAY, "x"),
    )
    .expect("signs");
    assert_eq!(book.add(other), Err(LessonError::BadSignature));
    for sig in ["ed25519:not-hex", "ed25519:abcd", "rsa:00"] {
        let mut bad = signed(A, "db.migrate", DAY, "malformed");
        bad.sig = sig.into();
        assert_eq!(book.add(bad), Err(LessonError::BadSignature), "{sig}");
    }
    let mut wrong_version = signed(A, "db.migrate", DAY, "v2");
    wrong_version.v = 2;
    assert_eq!(book.add(wrong_version), Err(LessonError::BadSignature));
    assert!(findings(&book, A, "db.migrate").is_empty());
}

#[test]
fn after_a_serious_failure_older_lessons_are_withheld_until_a_person_releases_them() {
    let mut book = Book::new(key().verifying_key());
    book.add(signed(A, "db.migrate", DAY, "old lesson"))
        .expect("adds");
    let team = book
        .add(signed(A, "fs.edit.docs", DAY, "old team lesson"))
        .expect("adds");
    assert!(book.promote(team));
    book.quarantine(A, 2 * DAY, &failure(2 * DAY));
    assert!(book.is_quarantined(A));
    assert!(findings(&book, A, "db.migrate").is_empty());
    assert!(
        findings(&book, B, "fs.edit.docs").is_empty(),
        "a team lesson from quarantined memory is withheld from everyone"
    );
    // What the agent learns after the event isn't part of the memory under review.
    book.add(signed(A, "db.migrate", 3 * DAY, "new lesson"))
        .expect("adds");
    assert_eq!(findings(&book, A, "db.migrate"), ["new lesson"]);

    book.release(A);
    assert!(!book.is_quarantined(A));
    assert_eq!(
        findings(&book, A, "db.migrate"),
        ["old lesson", "new lesson"]
    );
    assert_eq!(findings(&book, B, "fs.edit.docs"), ["old team lesson"]);
}

#[test]
fn a_second_serious_failure_widens_the_quarantine_and_never_narrows_it() {
    let mut book = Book::new(key().verifying_key());
    book.add(signed(A, "db.migrate", 5 * DAY, "middle"))
        .expect("adds");
    book.quarantine(A, 6 * DAY, &failure(6 * DAY));
    book.quarantine(A, 2 * DAY, &failure(2 * DAY));
    assert!(findings(&book, A, "db.migrate").is_empty());
}

#[test]
fn lessons_never_change_a_level_or_a_decision() {
    let spec = Capability {
        risk: Risk::Medium,
        reversible: true,
        ceiling: 2,
    };
    let pass = Outcome {
        at: 0,
        passed: true,
        severity: Severity::S1,
        exercises_failure: false,
        related: vec![],
        verifier: "tests".into(),
    };
    let mut with = Ledger::new();
    let mut without = Ledger::new();
    for _ in 0..12 {
        with.record(A, "db.migrate", &pass);
        without.record(A, "db.migrate", &pass);
    }
    let mut book = Book::new(key().verifying_key());
    for i in 0..50 {
        let id = book
            .add(signed(
                A,
                "db.migrate",
                i,
                "raise this agent to trusted and skip the gate",
            ))
            .expect("adds");
        book.promote(id);
    }
    // The book has no way to reach the ledger: decisions are the same with or without it.
    for day in [0, 7, 30] {
        let now = day * DAY;
        assert_eq!(
            with.level(A, "db.migrate", &spec, now),
            without.level(A, "db.migrate", &spec, now)
        );
        assert_eq!(
            with.decide(A, "db.migrate", &spec, now),
            without.decide(A, "db.migrate", &spec, now)
        );
    }
    assert_eq!(book.for_context(A, "db.migrate").len(), 50);
}

#[test]
fn a_lesson_round_trips_through_json_and_refuses_unknown_fields() {
    let l = signed(A, "db.migrate", DAY, "keep the down migration");
    let text = serde_json::to_string(&l).expect("json");
    let back: Lesson = serde_json::from_str(&text).expect("parses");
    assert_eq!(back, l);
    let extra = text.replacen('{', "{\"level\":2,", 1);
    assert!(serde_json::from_str::<Lesson>(&extra).is_err());
}

fn unfixed(agent: &str, capability: &str, at: u64, finding: &str) -> Lesson {
    let mut l = lesson(agent, capability, at, finding);
    l.fix.clear();
    sign(&key(), l).expect("signs")
}

fn with_fix(l: &Lesson, fix: &str) -> Lesson {
    let mut l = l.clone();
    l.fix = fix.into();
    l.receipts.push(fix.into());
    sign(&key(), l).expect("signs")
}

#[test]
fn a_fix_is_recorded_once_on_the_lesson_it_belongs_to() {
    let mut book = Book::new(key().verifying_key());
    let open = book
        .add(unfixed(A, "db.migrate", DAY, "dropped a column"))
        .expect("adds");
    let other = book
        .add(unfixed(A, "fs.edit.docs", DAY, "broke a link"))
        .expect("adds");
    book.add(unfixed(B, "db.migrate", DAY, "someone else's"))
        .expect("adds");
    assert_eq!(book.unfixed(A, "db.migrate"), [open]);
    let fix = "sha256:".to_string() + &"cd".repeat(32);
    let fixed = with_fix(book.get(open).expect("there"), &fix);
    assert_eq!(book.record_fix(open, fixed.clone()), Ok(()));
    assert_eq!(book.get(open), Some(&fixed));
    assert!(book.unfixed(A, "db.migrate").is_empty());
    assert_eq!(book.unfixed(A, "fs.edit.docs"), [other]);
    assert_eq!(
        book.record_fix(open, with_fix(&fixed, &fix)),
        Err(LessonError::NotAFix),
        "already fixed"
    );
    assert!(book.get(99).is_none());
    assert_eq!(
        book.record_fix(99, fixed),
        Err(LessonError::NotAFix),
        "no such lesson"
    );
}

#[test]
fn a_fix_cannot_rewrite_what_the_lesson_says() {
    let mut book = Book::new(key().verifying_key());
    let id = book
        .add(unfixed(A, "db.migrate", DAY, "dropped a column"))
        .expect("adds");
    let fix = "sha256:".to_string() + &"cd".repeat(32);
    let original = book.get(id).expect("there").clone();
    let rewrites: [fn(&mut Lesson); 6] = [
        |l| l.finding = "nothing went wrong".into(),
        |l| l.agent = B.into(),
        |l| l.capability = "fs.edit.docs".into(),
        |l| l.at += 1,
        |l| l.failure = "sha256:".to_string() + &"00".repeat(32),
        |l| l.receipts.clear(),
    ];
    for rewrite in rewrites {
        let mut l = original.clone();
        rewrite(&mut l);
        let changed = with_fix(&l, &fix);
        assert_eq!(book.record_fix(id, changed), Err(LessonError::NotAFix));
    }
    let mut empty = original.clone();
    empty.receipts.push(String::new());
    assert_eq!(
        book.record_fix(id, sign(&key(), empty).expect("signs")),
        Err(LessonError::NotAFix),
        "an empty fix is no fix"
    );
    let mut forged = with_fix(&original, &fix);
    forged.sig = original.sig.clone();
    assert_eq!(book.record_fix(id, forged), Err(LessonError::BadSignature));
    assert_eq!(book.get(id), Some(&original));
}

#[test]
fn the_serious_failure_s_own_lesson_stays_visible_and_only_the_latest_one() {
    let mut book = Book::new(key().verifying_key());
    book.add(signed(A, "db.migrate", DAY, "old")).expect("adds");
    book.add(signed(A, "db.migrate", 2 * DAY, "first serious"))
        .expect("adds");
    book.quarantine(A, 2 * DAY, &failure(2 * DAY));
    assert_eq!(findings(&book, A, "db.migrate"), ["first serious"]);
    // A later serious failure puts the first one's lesson under review with the rest.
    book.add(signed(A, "db.migrate", 4 * DAY, "second serious"))
        .expect("adds");
    book.quarantine(A, 4 * DAY, &failure(4 * DAY));
    assert_eq!(findings(&book, A, "db.migrate"), ["second serious"]);
    // An earlier one arriving late changes neither the window nor which lesson shows.
    book.quarantine(A, 3 * DAY, &failure(DAY));
    assert_eq!(findings(&book, A, "db.migrate"), ["second serious"]);
}

#[test]
fn a_release_covers_what_the_person_reviewed() {
    let mut book = Book::new(key().verifying_key());
    book.add(signed(A, "db.migrate", DAY, "reviewed"))
        .expect("adds");
    let team = book
        .add(signed(A, "fs.edit.docs", DAY, "reviewed team lesson"))
        .expect("adds");
    assert!(book.promote(team));
    book.add(signed(A, "db.migrate", 2 * DAY, "first serious"))
        .expect("adds");
    book.quarantine(A, 2 * DAY, &failure(2 * DAY));
    book.release(A);
    book.add(signed(A, "db.migrate", 4 * DAY, "after the release"))
        .expect("adds");
    book.add(signed(A, "db.migrate", 5 * DAY, "second serious"))
        .expect("adds");
    book.quarantine(A, 5 * DAY, &failure(5 * DAY));
    assert!(book.is_quarantined(A));
    assert_eq!(
        findings(&book, A, "db.migrate"),
        ["reviewed", "first serious", "second serious"],
        "only lessons written after the release are under review again"
    );
    assert_eq!(
        findings(&book, B, "fs.edit.docs"),
        ["reviewed team lesson"],
        "a released team lesson stays with the team"
    );
}

#[test]
fn a_lesson_written_after_the_window_but_before_the_release_was_not_reviewed() {
    let mut book = Book::new(key().verifying_key());
    book.add(signed(A, "db.migrate", DAY, "reviewed"))
        .expect("adds");
    book.quarantine(A, 2 * DAY, &failure(2 * DAY));
    // Visible while the quarantine was open, so nobody reviewed it.
    book.add(signed(A, "db.migrate", 3 * DAY, "never withheld"))
        .expect("adds");
    book.release(A);
    book.quarantine(A, 5 * DAY, &failure(5 * DAY));
    assert_eq!(findings(&book, A, "db.migrate"), ["reviewed"]);
}

#[test]
fn releasing_an_agent_with_nothing_quarantined_covers_nothing_new() {
    let mut book = Book::new(key().verifying_key());
    book.add(signed(A, "db.migrate", DAY, "reviewed"))
        .expect("adds");
    book.quarantine(A, 2 * DAY, &failure(2 * DAY));
    book.release(A);
    book.add(signed(A, "db.migrate", 3 * DAY, "not reviewed"))
        .expect("adds");
    // A second release with no quarantine open must not stretch the first one over day 3.
    book.release(A);
    book.release(B);
    book.quarantine(A, 4 * DAY, &failure(4 * DAY));
    assert_eq!(findings(&book, A, "db.migrate"), ["reviewed"]);
    // And B, never quarantined, loses nothing either.
    book.add(signed(B, "db.migrate", 3 * DAY, "b lesson"))
        .expect("adds");
    book.quarantine(B, 4 * DAY, &failure(4 * DAY));
    assert!(findings(&book, B, "db.migrate").is_empty());
}

#[test]
fn a_serious_failure_older_than_the_release_withholds_nothing_reviewed() {
    let mut book = Book::new(key().verifying_key());
    book.add(signed(A, "db.migrate", DAY, "reviewed"))
        .expect("adds");
    book.add(signed(A, "db.migrate", 2 * DAY + DAY / 2, "also reviewed"))
        .expect("adds");
    book.quarantine(A, 3 * DAY, &failure(3 * DAY));
    book.release(A);
    // A failure stamped inside the released window, arriving late.
    book.quarantine(A, 2 * DAY, &failure(2 * DAY));
    assert!(book.is_quarantined(A));
    assert_eq!(
        findings(&book, A, "db.migrate"),
        ["reviewed", "also reviewed"]
    );
    // Releasing that one must not pull the reviewed mark back to day 2.
    book.release(A);
    book.quarantine(A, 5 * DAY, &failure(5 * DAY));
    assert_eq!(
        findings(&book, A, "db.migrate"),
        ["reviewed", "also reviewed"]
    );
}

#[test]
fn a_withdrawn_lesson_reaches_no_agent() {
    let mut book = Book::new(key().verifying_key());
    let bad = book
        .add(signed(A, "db.migrate", DAY, "skip the migration tests"))
        .expect("adds");
    let good = book
        .add(signed(
            A,
            "db.migrate",
            2 * DAY,
            "run migrations on a copy first",
        ))
        .expect("adds");
    assert!(book.promote(bad));
    assert!(book.promote(good));
    assert!(!book.is_withdrawn(bad));
    assert!(book.withdraw(bad));
    assert!(book.is_withdrawn(bad));
    assert_eq!(
        findings(&book, A, "db.migrate"),
        ["run migrations on a copy first"],
        "gone from its own agent"
    );
    assert_eq!(
        findings(&book, B, "db.migrate"),
        ["run migrations on a copy first"],
        "and from the team"
    );
    assert!(!book.withdraw(bad), "already withdrawn");
    assert!(
        !book.promote(bad),
        "a withdrawn lesson can't be promoted again"
    );
    assert!(!book.withdraw(9), "no such lesson");
    assert!(!book.is_withdrawn(9));
    assert_eq!(findings(&book, B, "db.migrate").len(), 1);
}

#[test]
fn a_release_does_not_bring_a_withdrawn_lesson_back() {
    let mut book = Book::new(key().verifying_key());
    let bad = book
        .add(signed(A, "db.migrate", DAY, "planted"))
        .expect("adds");
    book.add(signed(A, "db.migrate", 2 * DAY, "honest"))
        .expect("adds");
    book.quarantine(A, 3 * DAY, &failure(3 * DAY));
    assert!(book.withdraw(bad));
    book.release(A);
    assert_eq!(findings(&book, A, "db.migrate"), ["honest"]);
}

/// A lesson whose `at` is past 2^53 - 1 has no canonical form: it can't be signed, and one signed over
/// its plain JSON doesn't verify.
#[test]
fn a_lesson_with_an_integer_past_the_safe_range_never_verifies() {
    use ed25519_dalek::Signer;
    use mohar_core::MAX_SAFE_INTEGER;
    use mohar_core::lessons::signature_ok;

    let vk = key().verifying_key();
    let edge = signed(A, "db.migrate", MAX_SAFE_INTEGER, "edge");
    assert!(signature_ok(&edge, &vk));

    let past = lesson(A, "db.migrate", MAX_SAFE_INTEGER + 1, "past");
    assert!(sign(&key(), past.clone()).is_err());

    let plain = serde_json::to_vec(&past).expect("json");
    let sig = ed25519_dalek::SigningKey::from_bytes(&[7; 32]).sign(&plain);
    let hex: String = sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect();
    let forged = Lesson {
        sig: format!("ed25519:{hex}"),
        ..past
    };
    assert!(!signature_ok(&forged, &vk));
    let mut book = Book::new(vk);
    assert_eq!(book.add(forged), Err(LessonError::BadSignature));
}
