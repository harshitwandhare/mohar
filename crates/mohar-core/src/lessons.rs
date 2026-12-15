//! Lessons after a failure (docs/design.md section 4): what went wrong on a capability and the fix
//! that passed, signed with the log's key and handed back to the agent as context the next time it
//! works on that capability.
//!
//! A lesson is data the agent reads. Nothing here touches the trust ledger, so no lesson can move a
//! gate or a level. After a serious (S3 or S4) failure the agent's earlier lessons are quarantined
//! until a person releases them, since a mistake can come from bad memory as easily as from a bad step.
//! A release covers what the person reviewed: a later serious failure withholds only what came after.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, Signer, Verifier};
use serde::{Deserialize, Serialize};

use crate::{Error, SigningKey, VERSION, VerifyingKey, hex, safe_integers, unhex};

const SIG_PREFIX: &str = "ed25519:";

/// One lesson, as stored and signed.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Lesson {
    /// Format version.
    pub v: u32,
    /// The agent that failed.
    pub agent: String,
    /// The capability it failed on.
    pub capability: String,
    /// When the failure was verified, in seconds since the Unix epoch.
    pub at: u64,
    /// Hash of the receipt recording the failed outcome.
    pub failure: String,
    /// What the verifier found.
    pub finding: String,
    /// Hash of the receipt for the pass that fixed it, or empty while there is none.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fix: String,
    /// Hashes of every receipt involved.
    pub receipts: Vec<String>,
    /// Ed25519 signature over the canonical bytes without this field.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub sig: String,
}

/// Why a lesson wasn't taken into the book.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum LessonError {
    /// Its signature doesn't match its content and the log's key, or its version is unknown.
    #[error("lesson signature does not verify")]
    BadSignature,
    /// It isn't the same lesson with only its fix added, or the lesson already has one.
    #[error("not a fix for that lesson")]
    NotAFix,
}

fn signing_bytes(l: &Lesson) -> Result<Vec<u8>, Error> {
    safe_integers(&[Some(l.at)])?;
    let mut unsigned = l.clone();
    unsigned.sig.clear();
    serde_jcs::to_vec(&unsigned).map_err(|e| Error::Canonical(e.to_string()))
}

/// Sign `lesson` with the log's key, replacing any signature it had.
pub fn sign(key: &SigningKey, mut lesson: Lesson) -> Result<Lesson, Error> {
    lesson.sig.clear();
    let sig = key.0.sign(&signing_bytes(&lesson)?);
    lesson.sig = format!("{SIG_PREFIX}{}", hex(&sig.to_bytes()));
    Ok(lesson)
}

/// Whether `lesson` is a current-version lesson signed by `key`.
pub fn signature_ok(lesson: &Lesson, key: &VerifyingKey) -> bool {
    if lesson.v != VERSION {
        return false;
    }
    let Some(raw) = lesson.sig.strip_prefix(SIG_PREFIX).and_then(unhex) else {
        return false;
    };
    let Ok(bytes) = <[u8; 64]>::try_from(raw.as_slice()) else {
        return false;
    };
    // A lesson with an integer past 2^53 - 1 has no canonical form, so it never verifies.
    let Ok(msg) = signing_bytes(lesson) else {
        return false;
    };
    key.verify(&msg, &Signature::from_bytes(&bytes)).is_ok()
}

/// Every lesson for one log, with the team promotions and quarantines a person has made.
#[derive(Debug, Clone)]
pub struct Book {
    key: VerifyingKey,
    lessons: Vec<Lesson>,
    team: BTreeSet<usize>,
    /// Per agent, the time up to which its lessons are withheld, and the failure that set it: that
    /// failure's own lesson stays visible.
    quarantine: BTreeMap<String, (u64, String)>,
    /// Per agent, the time up to which a person has reviewed and released its lessons (#241).
    released: BTreeMap<String, u64>,
    /// Lessons a person withdrew: no agent gets them again (#236).
    withdrawn: BTreeSet<usize>,
}

impl Book {
    /// An empty book that accepts lessons signed by `key`.
    pub fn new(key: VerifyingKey) -> Self {
        Self {
            key,
            lessons: Vec::new(),
            team: BTreeSet::new(),
            quarantine: BTreeMap::new(),
            released: BTreeMap::new(),
            withdrawn: BTreeSet::new(),
        }
    }

    /// Take in a signed lesson. Returns its id, for [`Book::promote`].
    pub fn add(&mut self, lesson: Lesson) -> Result<usize, LessonError> {
        if !signature_ok(&lesson, &self.key) {
            return Err(LessonError::BadSignature);
        }
        self.lessons.push(lesson);
        Ok(self.lessons.len() - 1)
    }

    /// The lesson with this id.
    pub fn get(&self, id: usize) -> Option<&Lesson> {
        self.lessons.get(id)
    }

    /// The id of the lesson learned from the failed outcome receipt with this hash.
    pub fn by_failure(&self, failure: &str) -> Option<usize> {
        self.lessons.iter().position(|l| l.failure == failure)
    }

    /// Ids of `agent`'s lessons on `capability` that have no fix yet, oldest first.
    pub fn unfixed(&self, agent: &str, capability: &str) -> Vec<usize> {
        self.lessons
            .iter()
            .enumerate()
            .filter(|(_, l)| l.agent == agent && l.capability == capability && l.fix.is_empty())
            .map(|(id, _)| id)
            .collect()
    }

    /// Replace lesson `id` with `fixed`: the same lesson, signed again, with `fix` set and that hash
    /// added at the end of `receipts`. Nothing else may change, and a lesson gets one fix only.
    pub fn record_fix(&mut self, id: usize, fixed: Lesson) -> Result<(), LessonError> {
        if !signature_ok(&fixed, &self.key) {
            return Err(LessonError::BadSignature);
        }
        let Some(old) = self.lessons.get_mut(id) else {
            return Err(LessonError::NotAFix);
        };
        let mut expected = old.clone();
        expected.fix.clone_from(&fixed.fix);
        expected.receipts.push(fixed.fix.clone());
        expected.sig.clone_from(&fixed.sig);
        if !old.fix.is_empty() || fixed.fix.is_empty() || expected != fixed {
            return Err(LessonError::NotAFix);
        }
        *old = fixed;
        Ok(())
    }

    /// A person promotes a lesson to the team: every agent on its capability gets it. Returns false
    /// if there is no such lesson or it was withdrawn.
    pub fn promote(&mut self, id: usize) -> bool {
        if id >= self.lessons.len() || self.withdrawn.contains(&id) {
            return false;
        }
        self.team.insert(id);
        true
    }

    /// A person withdraws a lesson they judged wrong: neither its own agent nor the team gets it
    /// again, and no release brings it back. Returns false if there is no such lesson or it was
    /// already withdrawn.
    pub fn withdraw(&mut self, id: usize) -> bool {
        id < self.lessons.len() && self.withdrawn.insert(id)
    }

    /// Whether a person withdrew lesson `id`.
    pub fn is_withdrawn(&self, id: usize) -> bool {
        self.withdrawn.contains(&id)
    }

    /// After a serious failure at `at`, withhold every lesson `agent` built up until then that no
    /// earlier [`Book::release`] covered, its team lessons included, until a person releases them. The lesson from that failure itself (the one whose
    /// `failure` is `own`) stays visible: Mohar wrote it from the verified failure, not the agent, and it
    /// is the one most likely to stop a repeat (#175). A later failure widens the window and takes over
    /// as the visible one; an earlier one never narrows it.
    pub fn quarantine(&mut self, agent: &str, at: u64, own: &str) {
        match self.quarantine.get_mut(agent) {
            Some((until, _)) if *until > at => {}
            Some(q) => *q = (at, own.to_string()),
            None => {
                self.quarantine
                    .insert(agent.to_string(), (at, own.to_string()));
            }
        }
    }

    /// A person has looked at the quarantined lessons and lets them through again. The release covers
    /// the lessons that were withheld, the ones up to the end of the window: a later serious failure
    /// withholds only lessons written after that. A lesson written after the window and before the
    /// release was never withheld, so nobody reviewed it, and it stays open to the next quarantine.
    /// With no quarantine open this does nothing.
    pub fn release(&mut self, agent: &str) {
        let Some((until, _)) = self.quarantine.remove(agent) else {
            return;
        };
        let covered = self.released.entry(agent.to_string()).or_insert(until);
        *covered = (*covered).max(until);
    }

    /// Whether `agent`'s earlier lessons are withheld.
    pub fn is_quarantined(&self, agent: &str) -> bool {
        self.quarantine.contains_key(agent)
    }

    fn withheld(&self, l: &Lesson) -> bool {
        self.quarantine.get(&l.agent).is_some_and(|(until, own)| {
            l.at <= *until
                && l.failure != *own
                && self.released.get(&l.agent).is_none_or(|r| l.at > *r)
        })
    }

    /// The lessons to hand `agent` as context on `capability`, oldest first: its own and the team's,
    /// leaving out anything quarantined.
    pub fn for_context(&self, agent: &str, capability: &str) -> Vec<&Lesson> {
        self.lessons
            .iter()
            .enumerate()
            .filter(|(id, l)| {
                l.capability == capability
                    && (l.agent == agent || self.team.contains(id))
                    && !self.withdrawn.contains(id)
                    && !self.withheld(l)
            })
            .map(|(_, l)| l)
            .collect()
    }
}
