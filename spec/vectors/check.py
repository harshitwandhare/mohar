"""Independent check of the Mohar test vectors, written in Python with no code shared with the Rust
implementation. Needs: pip install cryptography

    python check.py v1.json                  check the byte-for-byte vectors
    python check.py conformance-v1.json      check every conformance case reaches its expected level
    python check.py --log DIR [--pinned-key FILE] [--checkpoints FILE ...]
                                             report the level (spec/receipts-v1.md) a log reaches

JCS (RFC 8785) matches json.dumps(sort_keys=True, separators=(",", ":"), ensure_ascii=False) for
receipts and checkpoints: every key is ASCII, the only numbers are integers below 2**53, and Python
escapes control characters the way RFC 8785 does. A general implementation needs a full JCS library.
"""
import hashlib, json, os, re, sys, tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

GENESIS = "sha256:" + "0" * 64
FIELDS = {
    None: {"v", "seq", "prev", "ts", "agent", "action", "decision", "sig", "verification", "person"},
    "agent": {"id", "key"},
    "action": {"capability", "tool", "target", "args_sha256"},
    "decision": {"result", "level", "by", "review", "to"},
    "verification": {"evidence_sha256", "kind", "of", "result", "review_secs", "reviewer"},
    "person": {"act", "by", "lesson", "until", "wrong"},
}
CHECKPOINT_FIELDS = {"v", "count", "head", "ts", "sig"}

canon = lambda o: json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
digest = lambda o: "sha256:" + hashlib.sha256(canon(o)).hexdigest()


def key(s):
    """An `ed25519:` key in strict lowercase hex, or None."""
    m = re.fullmatch(r"ed25519:([0-9a-f]{64})", (s or "").strip())
    return Ed25519PublicKey.from_public_bytes(bytes.fromhex(m.group(1))) if m else None


def signed(pub, obj):
    m = re.fullmatch(r"ed25519:([0-9a-f]{128})", obj.get("sig", ""))
    if not m:
        return False
    try:
        pub.verify(bytes.fromhex(m.group(1)), canon({k: v for k, v in obj.items() if k != "sig"}))
        return True
    except InvalidSignature:
        return False


def known_fields(r):
    """Every key is one the format defines, and the optional ones appear only when they say something
    (review and wrong only as true, verification and person only as objects, lesson and until never
    null). Anything else has a second spelling."""
    if set(r) - FIELDS[None] or r.get("decision", {}).get("review", True) is not True:
        return False
    if isinstance(r.get("person"), dict) and r["person"].get("wrong", True) is not True:
        return False
    for part in ("verification", "person"):
        if part in r and not isinstance(r[part], dict):
            return False
    if any(r.get("person", {}).get(k, "") is None for k in ("lesson", "until")) or any(
        r.get("verification", {}).get(k, "") is None for k in ("review_secs", "reviewer")
    ):
        return False
    to = r.get("decision", {}).get("to", ["x"])
    if not isinstance(to, list) or not to or not all(isinstance(n, str) for n in to):
        return False
    return all(set(r[part]) <= FIELDS[part] for part in FIELDS if part and part in r)


def safe_ints(r):
    """Section 2: seq, decision.level, verification.of, verification.review_secs and person.until are
    integers from 0 to 2**53 - 1. Past that, RFC 8785 libraries don't agree on a canonical form."""
    v, p = r.get("verification", {}), r.get("person", {})
    ints = [r.get("seq"), r.get("decision", {}).get("level")]
    ints += [d[k] for d, k in ((v, "of"), (v, "review_secs"), (p, "until")) if k in d]
    return all(type(n) is int and 0 <= n < 2**53 for n in ints)


def chain_ok(receipts, pub, start=0, prev=GENESIS):
    """Level 1: each receipt is version 1, in position, linked to the one before, and signed. A log
    whose older segments were archived starts at `start`, after the head a checkpoint vouched for."""
    for i, r in enumerate(receipts, start):
        if not known_fields(r) or not safe_ints(r):
            return False
        if (r.get("v"), r.get("seq")) != (1, i) or r.get("prev") != prev:
            return False
        if type(r["v"]) is not int or type(r["seq"]) is not int:
            return False
        if not signed(pub, r):
            return False
        prev = digest(r)
    return True


def checkpoints_ok(checkpoints, receipts, pub, start=0):
    """The log still holds every receipt each checkpoint vouched for. Receipts before `start` were
    archived, so checkpoints for them can only be checked for their signature."""
    for c in checkpoints:
        if set(c) - CHECKPOINT_FIELDS or c.get("v") != 1 or not signed(pub, c):
            return False
        if type(c.get("count")) is not int or not 0 <= c["count"] < 2**53:
            return False
        n = c["count"]
        if n > start and (start + len(receipts) < n or digest(receipts[n - 1 - start]) != c["head"]):
            return False
    return True


def rotated_ok(log, checkpoints, pub):
    """Section 7: the chain starts at the oldest segment present, or at receipt 0, from the head of a
    signed checkpoint there; every closed segment ends at a checkpoint; and the checkpoints hold."""
    start, receipts, ends = log
    if not checkpoints_ok(checkpoints, receipts, pub, start):
        return False
    prev = GENESIS
    if start:
        heads = {c["head"] for c in checkpoints if c["count"] == start}
        if len(heads) != 1:
            return False
        prev = heads.pop()
    counts = {c["count"] for c in checkpoints}
    return all(e in counts for e in ends) and chain_ok(receipts, pub, start, prev)


def holds(check, *args):
    """A check that can't be completed, on input of the wrong shape, fails."""
    try:
        return check(*args)
    except (AttributeError, KeyError, TypeError, ValueError):
        return False


def level(receipts, log_key, pinned, published, rotated=None):
    """The highest level in spec/receipts-v1.md the log reaches (Level 3 has no checks yet). A rotated
    log comes as (start, receipts, closed segment ends, its own checkpoints)."""
    if rotated:
        start, receipts, ends, local = rotated
        log = (start, receipts, ends)
        if not log_key or not holds(rotated_ok, log, local, log_key):
            return 0
        if not pinned or not published:
            return 1
        return 2 if holds(rotated_ok, log, local + published, pinned) else 1
    if not log_key or not holds(chain_ok, receipts, log_key):
        return 0
    if not pinned or not published or not holds(chain_ok, receipts, pinned):
        return 1
    return 2 if holds(checkpoints_ok, published, receipts, pinned) else 1


def no_repeats(pairs):
    keys = [k for k, _ in pairs]
    if len(keys) != len(set(keys)):
        raise ValueError("repeated key")
    return dict(pairs)


def jsonl(path):
    with open(path, encoding="utf-8") as f:
        return [json.loads(line, object_pairs_hook=no_repeats) for line in f if line.strip()]


SEGMENT_NAME = re.compile(r"[0-9]{20}\.jsonl")


def read_rotated(d):
    """(start, receipts, closed segment ends, own checkpoints) of a log with a segments/ directory, or
    None for one that never rotated. Raises ValueError for a layout that can't be read as one chain."""
    seg_dir = os.path.join(d, "segments")
    if not os.path.isdir(seg_dir):
        return None
    local_path, active_path = os.path.join(d, "checkpoints.jsonl"), os.path.join(d, "receipts.jsonl")
    local = jsonl(local_path) if os.path.exists(local_path) else []
    names = sorted(os.listdir(seg_dir))
    if not all(SEGMENT_NAME.fullmatch(n) for n in names):
        raise ValueError("a file in segments/ is not named by 20 digits")
    segments = [(int(n[:20]), jsonl(os.path.join(seg_dir, n))) for n in names]
    active = jsonl(active_path) if os.path.exists(active_path) else []
    if segments:
        start = segments[0][0]
    elif active:
        start = active[0]["seq"]
        if type(start) is not int:
            raise ValueError("seq is not an integer")
    else:
        start = max((c["count"] for c in local), default=0)
    receipts, ends, at = [], [], start
    for first, rs in segments:
        if first != at:
            raise ValueError(f"segment {first:020} doesn't start where the log so far ends, {at}")
        receipts += rs
        at += len(rs)
        ends.append(at)
    return start, receipts + active, ends, local


def level_of_dir(d, pinned_path=None, checkpoint_paths=()):
    """Read a log directory the way it sits on disk; anything unreadable counts against it."""
    try:
        rotated = read_rotated(d)
        receipts = rotated[1] if rotated else jsonl(os.path.join(d, "receipts.jsonl"))
        log_key = key(open(os.path.join(d, "public.key"), encoding="utf-8").read())
    except (OSError, ValueError, KeyError, TypeError):
        return 0
    # A file the caller named that can't be read is an error, never "nothing to check".
    pinned = key(open(pinned_path, encoding="utf-8").read()) if pinned_path else None
    if pinned_path and not pinned:
        raise ValueError(f"{pinned_path} is not an ed25519 public key")
    published = [c for p in checkpoint_paths for c in jsonl(p)]
    return level(receipts, log_key, pinned, published, rotated)


def check_bytes(v):
    pub = key(v["public_key"])
    prev = GENESIS
    for i, item in enumerate(v["receipts"]):
        r = item["receipt"]
        assert canon(r).hex() == item["canonical_hex"], f"canonical bytes differ at {i}"
        h = digest(r)
        assert h == item["sha256"], f"hash differs at {i}"
        assert r["prev"] == prev, f"chain link broken at {i}"
        if "verification" in r:
            # An outcome names an earlier decision and repeats its agent, action and decision.
            of = r["verification"]["of"]
            assert of < i, f"outcome at {i} names a later receipt"
            d = v["receipts"][of]["receipt"]
            assert "verification" not in d, f"outcome at {i} names another outcome"
            for k in ("agent", "action", "decision"):
                assert r[k] == d[k], f"outcome at {i} does not repeat its decision's {k}"
        assert signed(pub, r), f"signature fails at {i}"
        prev = h
    c = v["checkpoint"]
    assert c["head"] == prev and c["count"] == len(v["receipts"])
    assert signed(pub, c), "checkpoint signature fails"
    outcomes = sum("verification" in item["receipt"] for item in v["receipts"])
    print("independent check ok:", len(v["receipts"]), "receipts,", outcomes, "of them outcomes, and the checkpoint")


def check_conformance(v):
    """Write each case out as a log directory and read it back, so --log is what gets tested."""
    wrong = []
    for case in v["cases"]:
        with tempfile.TemporaryDirectory() as d:
            def write(name, text):
                with open(os.path.join(d, name), "w", encoding="utf-8", newline="\n") as f:
                    f.write(text)
            write("receipts.jsonl", "".join(json.dumps(r) + "\n" for r in case["receipts"]))
            if "segments" in case:
                os.mkdir(os.path.join(d, "segments"))
                for s in case["segments"]:
                    write(os.path.join("segments", s["name"]), "".join(json.dumps(r) + "\n" for r in s["receipts"]))
                write("checkpoints.jsonl", "".join(json.dumps(c) + "\n" for c in case["local_checkpoints"]))
            write("public.key", case["log_key"] + "\n")
            pinned = None
            if case["pinned_key"]:
                write("pinned.key", case["pinned_key"] + "\n")
                pinned = os.path.join(d, "pinned.key")
            write("published.jsonl", "".join(json.dumps(c) + "\n" for c in case["published_checkpoints"]))
            got = level_of_dir(d, pinned, [os.path.join(d, "published.jsonl")])
        print(f"{case['name']}: level {got}" + ("" if got == case["expect_level"] else f", expected {case['expect_level']}"))
        if got != case["expect_level"]:
            wrong.append(case["name"])
    assert not wrong, f"wrong level for {', '.join(wrong)}"
    print("independent check ok:", len(v["cases"]), "conformance cases")


def main(args):
    if args[:1] == ["--log"] and len(args) >= 2:
        d, rest, pinned, published = args[1], args[2:], None, []
        while rest:
            flag, value, rest = rest[0], rest[1] if len(rest) > 1 else None, rest[2:]
            if flag == "--pinned-key" and value:
                pinned = value
            elif flag == "--checkpoints" and value:
                published.append(value)
            else:
                sys.exit(__doc__)
        try:
            print("level", level_of_dir(d, pinned, published))
        except (OSError, ValueError) as e:
            sys.exit(f"check.py: {e}")
        return
    if len(args) != 1:
        sys.exit(__doc__)
    v = json.load(open(args[0], encoding="utf-8"))
    check_conformance(v) if "cases" in v else check_bytes(v)


if __name__ == "__main__":
    main(sys.argv[1:])
