"""Convert Mohar receipts into two other agent-record formats and check the result against each draft's
own rules. See spec/receipts-v1.md section 12 for the field mapping and what each format loses.

    python export.py              write spec/vectors/export/* from conformance-v1.json
    python export.py --check      rebuild every file, fail if one differs from the committed copy, if
                                  any breaks its draft's rules, or if a checker accepts a broken record

The input is the "person-receipt" case of conformance-v1.json: a decision allowed on the record, one
stopped at a gate, one a person allowed, an outcome, and a person extending a plan, plus the checkpoints
published for it. Every output is signed again with the test seed from v1.json, because neither format
signs the bytes Mohar signs.
"""

import base64
import hashlib
import json
import os
import re
import sys
from datetime import datetime

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

HERE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(HERE, "export")
SHARIF = "draft-sharif-agent-audit-trail-12"
SAHU = "draft-sahu-agent-action-receipts-01"
MAX_SAFE = 2**53 - 1

b64url = lambda b: base64.urlsafe_b64encode(b).rstrip(b"=").decode()
unb64url = lambda s: base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def in_profile(o, where="record"):
    """sharif-12 section 6.1 numeric profile: integers within +/-(2^53 - 1), no reals. Also refuses keys
    outside the Basic Multilingual Plane, the one place Python's key order (code points) and RFC 8785's
    (UTF-16 code units) can disagree. Inside these limits jcs() below writes RFC 8785 bytes."""
    if isinstance(o, bool) or o is None or isinstance(o, str):
        return
    if isinstance(o, int):
        assert -MAX_SAFE <= o <= MAX_SAFE, f"{where}: integer {o} is outside the JCS numeric profile"
    elif isinstance(o, float):
        raise AssertionError(f"{where}: real number {o} is outside the JCS numeric profile")
    elif isinstance(o, list):
        for v in o:
            in_profile(v, where)
    elif isinstance(o, dict):
        for k, v in o.items():
            assert all(ord(c) <= 0xFFFF for c in k), f"{where}: key {k!r} sorts differently under JCS"
            in_profile(v, where)
    else:
        raise AssertionError(f"{where}: {type(o).__name__} is not JSON")


def jcs(o):
    in_profile(o)
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def uuid4_from(*parts):
    """A UUID with version 4 and the RFC 9562 variant, taken from a hash so the output is reproducible.
    The draft asks for a fresh UUIDv4, which is random. This is the first open question in section 12."""
    b = bytearray(hashlib.sha256("\0".join(parts).encode()).digest()[:16])
    b[6] = (b[6] & 0x0F) | 0x40
    b[8] = (b[8] & 0x3F) | 0x80
    h = b.hex()
    return f"{h[:8]}-{h[8:12]}-{h[12:16]}-{h[16:20]}-{h[20:]}"


def ms(ts):
    return int(datetime.fromisoformat(ts.replace("Z", "+00:00")).timestamp() * 1000)


def raw_public(key):
    return key.public_key().public_bytes(Encoding.Raw, PublicFormat.Raw)


# draft-sharif-agent-audit-trail-12

SHARIF_REQUIRED = {
    "record_id", "timestamp", "agent_id", "principal", "agent_version", "session_id", "action_type",
    "action_detail", "outcome", "trust_level", "parent_record_id", "prev_hash", "record_phase",
}
SHARIF_DETAIL_REQUIRED = {
    "tool_call": {"tool_name", "parameters_hash"},
    "tool_response": {"tool_name", "response_hash", "parent_call_id"},
    "decision": {"decision_type"},
    "escalation": {"escalation_reason", "escalation_target"},
    "lifecycle": {"event"},
}
UUID4 = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}")
HEX64 = re.compile(r"[0-9a-f]{64}")


def sharif_kid(pub):
    """RFC 7638 thumbprint of the OKP JWK."""
    return b64url(hashlib.sha256(jcs({"crv": "Ed25519", "kty": "OKP", "x": b64url(pub)})).digest())


def record_hash(rec):
    """Section 6.1: SHA-256 of the JCS form with any detached batch object removed."""
    return hashlib.sha256(jcs({k: v for k, v in rec.items() if k != "batch"})).hexdigest()


def seal_sharif(records, key):
    """Chain and sign records in order: sequence numbers, parent links, prev_hash, signer and signature
    are written here, so a test can change a field and seal again to reach the rule it means to test."""
    kid = sharif_kid(raw_public(key))
    prev, parent = None, None
    for i, rec in enumerate(records):
        rec.pop("signature", None)
        rec.update(sequence_number=i, parent_record_id=parent, prev_hash=prev, sig_alg="Ed25519", signer_kid=kid)
        rec["signature"] = b64url(key.sign(hashlib.sha256(jcs(rec)).digest()))
        prev, parent = record_hash(rec), rec["record_id"]
    return records


def to_sharif(receipts, key):
    """One session per log, opened by the genesis record section 8.1 requires. Mohar receipt n is
    sequence number n + 1."""
    daemon = receipts[0]["agent"]["key"]
    session = uuid4_from("session", daemon)
    common = lambda r, rid: {
        "record_id": rid,
        "timestamp": r["ts"],
        "agent_id": "urn:mohar:agent:" + r["agent"]["id"],
        "principal": {"principal_type": "service", "principal_id": "urn:mohar:daemon:" + daemon,
                      "authority_ref": None},
        "agent_version": "0.0.0",
        "session_id": session,
        "trust_level": "L0",
    }
    ids = [uuid4_from("record", daemon, str(r["seq"])) for r in receipts]
    by_seq = {r["seq"]: rid for r, rid in zip(receipts, ids)}
    out = [dict(common(receipts[0], uuid4_from("genesis", daemon)), action_type="lifecycle",
                action_detail={"event": "session_start"}, outcome="success", record_phase="concurrent")]
    for r, rid in zip(receipts, ids):
        a, d = r["action"], r["decision"]
        rec = common(r, rid)
        if "verification" in r:
            v = r["verification"]
            rec.update(
                action_type="tool_response",
                action_detail={"tool_name": a["tool"], "response_hash": v["evidence_sha256"],
                               "parent_call_id": by_seq[v["of"]]},
                outcome={"pass": "success", "fail": "failure"}.get(v["result"], "success"),
                record_phase="post_execution",
            )
        elif "person" in r:
            p = r["person"]
            rec.update(
                action_type="decision",
                action_detail={"decision_type": "mohar." + p["act"], "policy_ref": a["capability"]},
                outcome="success",
                record_phase="concurrent",
                human_override={"operator_id": p["by"], "reason": p["act"], "original_action": None},
            )
        else:
            rec.update(
                action_type="tool_call",
                action_detail={"tool_name": a["tool"], "parameters_hash": a["args_sha256"]},
                outcome={"allow": "success", "escalate": "escalated", "deny": "denied"}[d["result"]],
                record_phase="pre_execution",
            )
            if d["by"] == "human":
                rec["human_override"] = {"operator_id": "unknown", "reason": "approved", "original_action": None}
        out.append(rec)
    return seal_sharif(out, key)


def check_sharif(records, pub):
    """Section 3 field rules and numeric profile, section 6.1 chain, 6.2 signature, 7 action details,
    8.1 genesis record."""
    prev, parent, seen, calls = None, None, set(), set()
    kid = sharif_kid(pub.public_bytes(Encoding.Raw, PublicFormat.Raw))
    for i, rec in enumerate(records):
        in_profile(rec, f"{SHARIF} record {i}")
        missing = SHARIF_REQUIRED - set(rec)
        assert not missing, f"{SHARIF} record {i} lacks {sorted(missing)}"
        assert UUID4.fullmatch(rec["record_id"]) and UUID4.fullmatch(rec["session_id"]), f"record {i}: not UUIDv4"
        assert rec["record_id"] not in seen, f"{SHARIF} record {i}: record_id repeats"
        seen.add(rec["record_id"])
        assert rec["session_id"] == records[0]["session_id"], f"record {i}: session_id"
        assert rec["action_type"] in SHARIF_DETAIL_REQUIRED, f"record {i}: action_type"
        detail = rec["action_detail"]
        missing = SHARIF_DETAIL_REQUIRED[rec["action_type"]] - set(detail)
        assert not missing, f"{SHARIF} record {i}: action_detail lacks {sorted(missing)}"
        assert not any(k.startswith("aat_") for k in detail), f"record {i}: reserved prefix"
        if rec["action_type"] == "tool_call":
            calls.add(rec["record_id"])
        if rec["action_type"] == "tool_response":
            assert detail["parent_call_id"] in calls, f"{SHARIF} record {i}: parent_call_id names no earlier tool_call"
            assert HEX64.fullmatch(detail["response_hash"]), f"record {i}: response_hash"
        if i == 0:
            assert (rec["action_type"], detail.get("event"), rec["record_phase"]) == (
                "lifecycle", "session_start", "concurrent"), f"{SHARIF} record 0 is not a genesis record"
        assert rec["outcome"] in {"success", "failure", "timeout", "denied", "escalated"}, f"record {i}: outcome"
        assert rec["trust_level"] in {"L0", "L1", "L2", "L3", "L4"}, f"record {i}: trust_level"
        assert rec["trust_level"] in {"L0", "L1"} or rec["principal"]["authority_ref"] is not None, (
            f"{SHARIF} record {i}: authority_ref is null at {rec['trust_level']}")
        assert rec["record_phase"] in {"pre_execution", "post_execution", "concurrent"}, f"record {i}: phase"
        assert set(rec["principal"]) == {"principal_type", "principal_id", "authority_ref"}, f"record {i}: principal"
        assert rec["sequence_number"] == i, f"{SHARIF} record {i}: sequence_number"
        assert rec["prev_hash"] == prev and (prev is None or HEX64.fullmatch(prev)), f"{SHARIF} record {i}: prev_hash"
        assert rec["parent_record_id"] == parent, f"record {i}: parent_record_id"
        assert rec["sig_alg"] == "Ed25519" and rec["signer_kid"] == kid, f"record {i}: signer"
        unsigned = {k: v for k, v in rec.items() if k not in ("signature", "signature_classical", "batch")}
        try:
            pub.verify(unb64url(rec["signature"]), hashlib.sha256(jcs(unsigned)).digest())
        except InvalidSignature:
            raise AssertionError(f"{SHARIF} record {i}: signature fails")
        prev, parent = record_hash(rec), rec["record_id"]


# draft-sahu-agent-action-receipts-01

SAHU_ORDER = ["step_id", "action_id", "params", "success", "ts_ms", "seq", "actor", "prev_hash"]
HEAD_PREFIX = b"agent-receipt-head-v1:"
HEAD_ORDER = ["chain_id", "count", "head_hash", "asserted_ts_ms"]


def compact(rec, order):
    """Section 4: compact JSON, top-level members in the draft's fixed order, absent ones left out,
    members inside params sorted."""
    parts = []
    for k in order:
        if k not in rec:
            continue
        v = jcs(rec[k]).decode() if k == "params" else json.dumps(rec[k], separators=(",", ":"), ensure_ascii=False)
        parts.append(json.dumps(k) + ":" + v)
    return "{" + ",".join(parts) + "}"


def sahu_signed_bytes(rec):
    return compact(rec, SAHU_ORDER).encode()


def sahu_line(rec):
    """How a receipt is written to the log: its signed members, then public_key and signature."""
    return compact(rec, SAHU_ORDER)[:-1] + ',"public_key":"' + rec["public_key"] + '","signature":"' + rec["signature"] + '"}'


def seal_sahu(recs, key):
    """Chain and sign receipts in order. seq is left as given, so a test can break it and still reach
    the section 7 checks past a valid signature and chain."""
    pub, out, prev = raw_public(key).hex(), [], None
    for rec in recs:
        rec.pop("prev_hash", None)
        if prev is not None:
            rec["prev_hash"] = prev
        rec["public_key"] = pub
        rec["signature"] = key.sign(sahu_signed_bytes(rec)).hex()
        line = sahu_line(rec)
        prev = hashlib.sha256(line.encode()).hexdigest()
        out.append(line)
    return out


def sahu_receipts(receipts):
    recs = []
    for i, r in enumerate(receipts):
        params = {"capability": r["action"]["capability"], "target": r["action"]["target"],
                  "args_sha256": r["action"]["args_sha256"], "decision": r["decision"], "mohar_seq": r["seq"]}
        if "verification" in r:
            params["verification"] = r["verification"]
            success = r["verification"]["result"] == "pass"
        elif "person" in r:
            params["person"] = r["person"]
            success = True
        else:
            success = r["decision"]["result"] == "allow"
        recs.append({"step_id": str(r["seq"]), "action_id": r["action"]["tool"], "params": params,
                     "success": success, "ts_ms": ms(r["ts"]), "seq": i, "actor": {"agent": r["agent"]["id"]}})
    return recs


def to_sahu(receipts, key):
    return seal_sahu(sahu_receipts(receipts), key)


def check_sahu(lines, pub_hex):
    """Section 3 members and types, 5 signature, 6 chain over the exact line bytes, 7 sequence numbers,
    8 step 6 repeated step_id."""
    prev, seen = None, set()
    numbered = any("seq" in json.loads(line) for line in lines)
    for i, line in enumerate(lines):
        rec = json.loads(line)
        for k, t in (("step_id", str), ("action_id", str), ("success", bool), ("ts_ms", int),
                     ("public_key", str), ("signature", str)):
            assert type(rec.get(k)) is t, f"{SAHU} line {i}: {k}"
        assert "params" in rec, f"{SAHU} line {i}: params"
        assert list(rec.get("actor", {})) in (["agent"], ["user"], ["agent", "user"]), f"line {i}: actor"
        assert rec.get("prev_hash") == prev, f"{SAHU} line {i}: prev_hash"
        assert re.fullmatch(r"[0-9a-f]{64}", rec["public_key"]) and rec["public_key"] == pub_hex
        assert re.fullmatch(r"[0-9a-f]{128}", rec["signature"]), f"{SAHU} line {i}: signature form"
        try:
            Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
                bytes.fromhex(rec["signature"]), sahu_signed_bytes(rec))
        except InvalidSignature:
            raise AssertionError(f"{SAHU} line {i}: signature fails")
        assert rec["step_id"] not in seen, f"{SAHU} line {i}: step_id repeats"
        seen.add(rec["step_id"])
        if numbered:
            assert "seq" in rec, f"{SAHU} line {i}: seq missing while other lines carry it"
            seq = rec["seq"]
            assert type(seq) is int and seq >= 0, f"{SAHU} line {i}: seq is not a non-negative integer"
            assert seq >= i, f"{SAHU} line {i}: seq {seq} repeats a position"
            assert seq == i, f"{SAHU} line {i}: seq gap, {seq} where {i} was due"
        prev = hashlib.sha256(line.encode()).hexdigest()


def to_head(lines, checkpoint, key):
    """Section 9 head assertion for the log as it stood at a published Mohar checkpoint."""
    count = checkpoint["count"]
    head = {"chain_id": hashlib.sha256(lines[0].encode()).hexdigest(), "count": count,
            "head_hash": hashlib.sha256(lines[count - 1].encode()).hexdigest(),
            "asserted_ts_ms": ms(checkpoint["ts"])}
    head["public_key"] = raw_public(key).hex()
    head["signature"] = key.sign(HEAD_PREFIX + compact(head, HEAD_ORDER).encode()).hex()
    return compact(head, HEAD_ORDER + ["public_key", "signature"])


def check_head(text, lines, pub_hex):
    """Section 9: recompute chain_id and head_hash, compare count with the lines presented, verify the
    signature over the prefixed bytes, and check the key."""
    head = json.loads(text)
    assert list(head) == HEAD_ORDER + ["public_key", "signature"], "head assertion: members"
    assert head["public_key"] == pub_hex, "head assertion: key"
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(pub_hex)).verify(
            bytes.fromhex(head["signature"]), HEAD_PREFIX + compact(head, HEAD_ORDER).encode())
    except InvalidSignature:
        raise AssertionError("head assertion: signature fails")
    assert head["count"] == len(lines), f"head assertion: count {head['count']}, log has {len(lines)}"
    assert head["chain_id"] == hashlib.sha256(lines[0].encode()).hexdigest(), "head assertion: chain_id"
    assert head["head_hash"] == hashlib.sha256(lines[-1].encode()).hexdigest(), "head assertion: head_hash"


def refused(expect, check, *args):
    try:
        check(*args)
    except AssertionError as e:
        assert expect in str(e), f"{check.__name__} refused for the wrong reason: {e} (wanted {expect!r})"
        return
    raise AssertionError(f"{check.__name__} accepted a broken record (wanted {expect!r})")


def load():
    conformance = json.load(open(os.path.join(HERE, "conformance-v1.json"), encoding="utf-8"))
    seed = bytes.fromhex(json.load(open(os.path.join(HERE, "v1.json"), encoding="utf-8"))["seed_hex"])
    case = next(c for c in conformance["cases"] if c["name"] == "person-receipt")
    return case, Ed25519PrivateKey.from_private_bytes(seed)


def build():
    case, key = load()
    pub_hex = raw_public(key).hex()
    sharif = to_sharif(case["receipts"], key)
    sahu = to_sahu(case["receipts"], key)
    checkpoint = case["published_checkpoints"][-1]
    head = to_head(sahu, checkpoint, key)
    check_sharif(sharif, key.public_key())
    check_sahu(sahu, pub_hex)
    check_head(head, sahu[:checkpoint["count"]], pub_hex)
    return {
        SHARIF + ".jsonl": "".join(json.dumps(r, ensure_ascii=False) + "\n" for r in sharif),
        SAHU + ".jsonl": "".join(line + "\n" for line in sahu),
        SAHU + ".head.json": head + "\n",
    }


def broken_records():
    """Each checker must refuse a changed record, or it proves nothing. Every case says which rule should
    catch it. Changes that a signature or chain would catch anyway are sealed again first."""
    case, key = load()
    receipts, pub, pub_hex = case["receipts"], key.public_key(), raw_public(key).hex()

    def sharif(edit, expect, seal=True):
        records = to_sharif(receipts, key)
        changed = edit(records)
        records = changed if isinstance(changed, list) else records
        if seal:
            seal_sharif(records, key)
        refused(expect, check_sharif, records, pub)

    sharif(lambda r: r[3].update(outcome="denied"), "signature fails", seal=False)
    sharif(lambda r: r[3].update(timestamp="2026-11-03T14:23:41.556Z"), "signature fails", seal=False)
    sharif(lambda r: r[3].update(prev_hash="0" * 64), "prev_hash", seal=False)
    sharif(lambda r: r[1:], "not a genesis record")
    sharif(lambda r: r[4]["action_detail"].pop("parent_call_id"), "lacks ['parent_call_id']")
    sharif(lambda r: r[4]["action_detail"].update(parent_call_id=r[0]["record_id"]), "names no earlier tool_call")
    sharif(lambda r: r[4]["action_detail"].update(parent_call_id=r[4]["record_id"]), "names no earlier tool_call")
    sharif(lambda r: r[4]["action_detail"].update(parent_call_id=r[5]["record_id"]), "names no earlier tool_call")
    sharif(lambda r: r[2].update(record_id=r[1]["record_id"]), "record_id repeats")
    sharif(lambda r: r[2].update(trust_level="L2"), "authority_ref is null at L2")
    sharif(lambda r: r[4]["action_detail"].update(response_size=2**53), "record 4: integer 9007199254740992",
           seal=False)
    sharif(lambda r: r[5]["action_detail"].update(confidence=0.5), "record 5: real number 0.5", seal=False)

    def sahu(edit, expect, seal=True):
        recs = sahu_receipts(receipts)
        if seal:
            edit(recs)
            lines = seal_sahu(recs, key)
        else:
            lines = seal_sahu(recs, key)
            lines[2] = edit(lines[2])
            assert lines[2] != to_sahu(receipts, key)[2]
        refused(expect, check_sahu, lines, pub_hex)

    sahu(lambda line: line.replace('"success":true', '"success":false', 1), "signature fails", seal=False)
    sahu(lambda line: line.replace('"ts_ms":17', '"ts_ms":18', 1), "signature fails", seal=False)
    sahu(lambda line: line.replace('"seq":2', '"seq":3', 1), "signature fails", seal=False)
    sahu(lambda r: r[3].update(seq=4) or r[4].update(seq=5), "line 3: seq gap")
    sahu(lambda r: r[3].update(seq=2) or r[4].update(seq=3), "line 3: seq 2 repeats a position")
    sahu(lambda r: [x.update(seq=x["seq"] + 1) for x in r], "line 0: seq gap")
    sahu(lambda r: r[3].pop("seq"), "line 3: seq missing")
    sahu(lambda r: r[2].update(seq=-1), "line 2: seq is not a non-negative integer")
    sahu(lambda r: r[3].update(step_id=r[1]["step_id"]), "line 3: step_id repeats")

    lines = to_sahu(receipts, key)
    checkpoint = case["published_checkpoints"][-1]
    head = to_head(lines, checkpoint, key)
    n = checkpoint["count"]
    refused("count 4, log has 3", check_head, head, lines[: n - 1], pub_hex)
    refused("count 4, log has 5", check_head, head, lines, pub_hex)
    refused("signature fails", check_head, head.replace('"count":4', '"count":3'), lines[: n - 1], pub_hex)
    other = lines[:]
    other[0] = other[0].replace('"ts_ms":17', '"ts_ms":18', 1)
    refused("chain_id", check_head, head, other[:n], pub_hex)
    unprefixed = json.loads(head)
    unprefixed["signature"] = key.sign(compact(unprefixed, HEAD_ORDER).encode()).hex()
    refused("signature fails", check_head, compact(unprefixed, HEAD_ORDER + ["public_key", "signature"]),
            lines[:n], pub_hex)


def main(args):
    files = build()
    if args == ["--check"]:
        for name, text in files.items():
            with open(os.path.join(OUT, name), encoding="utf-8") as f:
                assert f.read() == text, f"export/{name} is out of date; run export.py"
        broken_records()
        print("export ok:", ", ".join(files), "rebuilt, unchanged, and each meets its draft's rules")
        return
    if args:
        sys.exit(__doc__)
    os.makedirs(OUT, exist_ok=True)
    for name, text in files.items():
        with open(os.path.join(OUT, name), "w", encoding="utf-8", newline="\n") as f:
            f.write(text)
    print("wrote", ", ".join(files))


if __name__ == "__main__":
    main(sys.argv[1:])
