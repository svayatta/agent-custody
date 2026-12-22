"""Receipt verification, written from the receipt specification v0.2 (site/receipt/v0.2.md).

This module shares no code with the TypeScript verifiers. It reads a bundle, the
public keys a verifier trusts, and optionally a copy of the log, and reports
every check by the name the specification gives it.

    python -m agent_custody.verify receipts/<id>.json --issuer-key gateway.pub --principal-key principal.pub
"""

from __future__ import annotations

import argparse
import base64
import binascii
import calendar
import hashlib
import hmac
import ipaddress
import json
import os
import re
import sys
from dataclasses import dataclass, field
from typing import Any, Iterable, Optional

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa, utils
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

RECEIPT_PREDICATE = "https://agent-custody.dev/receipt/v0.2"
AUTHORIZATION_PREDICATE = "https://agent-custody.dev/authorization/v0.1"
STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
IN_TOTO = "application/vnd.in-toto+json"
TREEHEAD = "application/vnd.agent-custody.treehead+json"
DELEGATION = "application/vnd.agent-custody.delegation+json"
APPROVAL = "application/vnd.agent-custody.approval+json"
BUILD_RESULT = "application/vnd.agent-custody.build-result+json"
UPSTREAM = "application/vnd.agent-custody.upstream+json"

FORWARDED = ("executed", "failed", "error")


# Addresses that are not the public internet; the same list as packages/receipts/src/addresses.ts.
_INTERNAL_NETWORKS = [ipaddress.ip_network(n) for n in (
    "0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12", "192.0.0.0/24",
    "192.168.0.0/16", "198.18.0.0/15", "224.0.0.0/4", "240.0.0.0/4", "::/96", "::ffff:0:0:0/96", "64:ff9b:1::/48", "100::/64",
    "2001::/23", "2001:db8::/32", "3ffe::/16", "3fff::/20", "5f00::/16", "fc00::/7", "fe80::/10", "fec0::/10", "ff00::/8")]
_NAT64 = ipaddress.ip_network("64:ff9b::/96")


def _address(ip: str):
    """The address, with an IPv4-mapped one as IPv4, or None when it is not an address."""
    # brackets count only as one pair around a whole IPv6 address, and only an IPv6 address has a zone
    text = ip[1:-1] if ip.startswith("[") and ip.endswith("]") else ip
    try:
        addr = ipaddress.ip_address(text.split("%")[0])
    except ValueError:
        return None
    if addr.version == 4 and text.split("%")[0] != ip:
        return None
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _internal_address(ip: str) -> bool:
    """True when ip is not a public address, or not an address at all."""
    addr = _address(ip)
    if addr is None:
        return True
    if addr.version == 6 and addr in _NAT64:
        # a DNS64 answer can wrap an internal IPv4 address
        addr = ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
    elif addr.version == 6 and addr.sixtofour is not None:
        addr = addr.sixtofour
    return any(addr.version == n.version and addr in n for n in _INTERNAL_NETWORKS)
STATUSES = ("executed", "failed", "denied", "error", "withheld")
MAX_CHAIN_DEPTH = 4
STRIPE_TOLERANCE_SECONDS = 300
MAX_SAFE_INTEGER = 2**53 - 1

HEX64 = re.compile(r"^[0-9a-f]{64}$")
UUID = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
INSTANT = re.compile(
    r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d+))?(Z|[+-]\d{2}:\d{2})$"
)


# Canonical JSON and digests


ARRAY_INDEX = re.compile(r"^(0|[1-9][0-9]*)$")


def _is_index(key: str) -> bool:
    return bool(ARRAY_INDEX.match(key)) and int(key) < 2**32 - 1


def _key_order(keys: Iterable[str]) -> list[str]:
    """Array-index keys first in numeric order, then the rest by UTF-16 code unit: the order JSON.stringify emits
    for keys inserted sorted, which is what the v0.2 producer hashes."""
    indexes = sorted((k for k in keys if _is_index(k)), key=int)
    rest = sorted((k for k in keys if not _is_index(k)), key=lambda k: k.encode("utf-16-be", "surrogatepass"))
    return indexes + rest


def _number(value: float) -> str:
    # JSON.stringify writes a number that is not finite, such as 1e400 as a parser reads it, as null
    if value != value or value in (float("inf"), float("-inf")):
        return "null"
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    mantissa, _, exponent = repr(abs(value)).partition("e")
    whole, _, fraction = mantissa.partition(".")
    all_digits = whole + fraction
    stripped = all_digits.lstrip("0")
    n = len(whole) + int(exponent or 0) - (len(all_digits) - len(stripped))
    digits = stripped.rstrip("0")
    k = len(digits)
    if k <= n <= 21:
        text = digits + "0" * (n - k)
    elif 0 < n <= 21:
        text = digits[:n] + "." + digits[n:]
    elif -6 < n <= 0:
        text = "0." + "0" * -n + digits
    else:
        e = n - 1
        text = (digits[0] + ("." + digits[1:] if k > 1 else "")) + "e" + ("+" if e >= 0 else "-") + str(abs(e))
    return sign + text


def _string(value: str) -> str:
    text = json.dumps(value, ensure_ascii=False)
    return re.sub(r"[\ud800-\udfff]", lambda m: "\\u%04x" % ord(m.group()), text)


def canonical_json(value: Any) -> str:
    """No whitespace, keys in the producer's order, numbers as ECMAScript prints them (integers beyond 2^53 as the
    double a JavaScript parser reads)."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) <= MAX_SAFE_INTEGER:
            return str(value)
        try:
            return _number(float(value))
        except OverflowError:
            return "null"
    if isinstance(value, float):
        return _number(value)
    if isinstance(value, str):
        return _string(value)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    if isinstance(value, dict):
        return "{" + ",".join(_string(k) + ":" + canonical_json(value[k]) for k in _key_order(value)) + "}"
    raise TypeError(f"not a JSON value: {type(value).__name__}")


def _utf8(text: str) -> bytes:
    return text.encode("utf-8", "surrogatepass")


def digest(value: Any) -> str:
    return hashlib.sha256(_utf8(canonical_json(value))).hexdigest()


def _strict_object(pairs: list) -> dict:
    out: dict = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def _not_json(literal: str) -> Any:
    # json.loads reads NaN, Infinity and -Infinity; JSON.parse refuses them, and so does every verifier
    raise ValueError(f"{literal} is not JSON")


def parse_json(data: bytes | str) -> Any:
    return json.loads(data, object_pairs_hook=_strict_object, parse_constant=_not_json)


# Keys and DSSE


@dataclass(frozen=True)
class PublicKey:
    keyid: str
    key: Ed25519PublicKey


def load_public_key(pem: str | bytes) -> PublicKey:
    key = serialization.load_pem_public_key(pem.encode() if isinstance(pem, str) else pem)
    if not isinstance(key, Ed25519PublicKey):
        raise ValueError("not an Ed25519 public key")
    # such a key verifies a signature that no private key made
    if _weak_ed25519(key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw)):
        raise ValueError("an Ed25519 public key of small order, not on the curve, or not canonically encoded")
    der = key.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
    return PublicKey(hashlib.sha256(der).hexdigest(), key)


def pae(payload_type: str, payload: bytes) -> bytes:
    t = _utf8(payload_type)
    return b"DSSEv1 %d %s %d %s" % (len(t), t, len(payload), payload)


def _b64(text: Any) -> Optional[bytes]:
    if not isinstance(text, str):
        return None
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError):
        return None


def _b64_exact(text: Any, size: Optional[int] = None) -> bool:
    """non-empty base64 that encodes back to itself, of exactly `size` bytes when given"""
    raw = _b64(text)
    return raw is not None and text != "" and (size is None or len(raw) == size) and base64.b64encode(raw).decode("ascii") == text


def _is_envelope(env: Any) -> bool:
    return (
        isinstance(env, dict)
        and isinstance(env.get("payloadType"), str)
        and isinstance(env.get("payload"), str)
        and isinstance(env.get("signatures"), list)
        and all(isinstance(s, dict) and isinstance(s.get("keyid"), str) and isinstance(s.get("sig"), str) for s in env["signatures"])
    )


def dsse_signers(env: Any, keys: Iterable[PublicKey]) -> list[str]:
    """Keyids of the given keys whose signature on the envelope verifies, each once."""
    if not _is_envelope(env):
        return []
    payload = _b64(env["payload"])
    if payload is None:
        return []
    message = pae(env["payloadType"], payload)
    by_id = {k.keyid: k for k in keys}
    found: list[str] = []
    for sig in env["signatures"]:
        key = by_id.get(sig["keyid"])
        raw = _b64(sig["sig"])
        if key is None or raw is None or key.keyid in found:
            continue
        try:
            key.key.verify(raw, message)
        except InvalidSignature:
            continue
        found.append(key.keyid)
    return found


def dsse_first_signer(env: Any, keys: Iterable[PublicKey]) -> list[str]:
    """As dsseVerify reads an envelope with one signer: the first signature by one of the keys decides, and no later
    signature is read. The keyid of that signature when it verifies, else nothing. Approvals and witness cosignatures
    have several signers, and use dsse_signers."""
    if not _is_envelope(env) or not env["signatures"]:
        return []
    payload = _b64(env["payload"])
    if payload is None:
        return []
    by_id = {k.keyid: k for k in keys}
    sig = next((s for s in env["signatures"] if s["keyid"] in by_id), None)
    if sig is None:
        return []
    raw = _b64(sig["sig"])
    try:
        if raw is None:
            return []
        by_id[sig["keyid"]].key.verify(raw, pae(env["payloadType"], payload))
    except InvalidSignature:
        return []
    return [sig["keyid"]]

def dsse_payload(env: Any) -> Any:
    if not _is_envelope(env):
        return None
    payload = _b64(env["payload"])
    if payload is None:
        return None
    try:
        return parse_json(payload)
    except ValueError:
        return None


# Merkle tree, RFC 6962 hashing, RFC 9162 proofs


def leaf_hash(leaf: bytes) -> bytes:
    return hashlib.sha256(b"\x00" + leaf).digest()


def node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(b"\x01" + left + right).digest()


def tree_root(leaf_hashes: list[bytes]) -> bytes:
    n = len(leaf_hashes)
    if n == 0:
        return hashlib.sha256(b"").digest()
    if n == 1:
        return leaf_hashes[0]
    k = 1
    while k * 2 < n:
        k *= 2
    return node_hash(tree_root(leaf_hashes[:k]), tree_root(leaf_hashes[k:]))


def _digests(*values: Any) -> bool:
    """Every value is 32 bytes. With children of other widths, sha256(0x01 || left || right) no longer fixes where one
    child ends and the other begins, so a 16-byte leaf and a 48-byte sibling hash like the real 32-byte children."""
    return all(isinstance(v, (bytes, bytearray)) and len(v) == 32 for v in values)


def root_from_inclusion(index: int, size: int, leaf: bytes, proof: list[bytes]) -> Optional[bytes]:
    if not (_is_size(index) and _is_size(size)) or not 0 <= index < size:
        return None
    if not isinstance(proof, list) or not _digests(leaf, *proof):
        return None
    fn, sn, r = index, size - 1, leaf
    for p in proof:
        if sn == 0:
            return None
        if fn & 1 or fn == sn:
            r = node_hash(p, r)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            r = node_hash(r, p)
        fn >>= 1
        sn >>= 1
    return r if sn == 0 else None


def verify_consistency(old_size: int, new_size: int, old_root: bytes, new_root: bytes, proof: list[bytes]) -> bool:
    if not (_is_size(old_size) and _is_size(new_size)) or old_size > new_size:
        return False
    if not isinstance(proof, list) or not _digests(old_root, new_root, *proof):
        return False
    # the empty tree has one root, sha256 of nothing; any other root at size 0, old or new, is a head no log could have signed
    empty = hashlib.sha256(b"").digest()
    if old_size == 0:
        return not proof and old_root == empty and (new_size > 0 or new_root == empty)
    if old_size == new_size:
        return not proof and old_root == new_root
    if not proof:
        return False
    path = list(proof)
    if old_size & (old_size - 1) == 0:
        path.insert(0, old_root)
    fn, sn = old_size - 1, new_size - 1
    while fn & 1:
        fn >>= 1
        sn >>= 1
    fr = sr = path[0]
    for c in path[1:]:
        if sn == 0:
            return False
        if fn & 1 or fn == sn:
            fr = node_hash(c, fr)
            sr = node_hash(c, sr)
            while not fn & 1 and fn != 0:
                fn >>= 1
                sn >>= 1
        else:
            sr = node_hash(sr, c)
        fn >>= 1
        sn >>= 1
    return fr == old_root and sr == new_root and sn == 0


def _hashes(values: Any) -> Optional[list[bytes]]:
    if not isinstance(values, list) or not all(isinstance(h, str) and HEX64.fullmatch(h) for h in values):
        return None
    return [bytes.fromhex(h) for h in values]


def _is_size(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def _is_inclusion(value: Any) -> bool:
    return (
        isinstance(value, dict)
        and _is_size(value.get("leafIndex"))
        and _is_size(value.get("treeSize"))
        and _hashes(value.get("hashes")) is not None
    )


# Time


def parse_instant(text: Any) -> Optional[float]:
    """Seconds since the epoch for an ISO 8601 time with an offset, or None."""
    if not isinstance(text, str):
        return None
    m = INSTANT.match(text)
    if not m:
        return None
    year, month, day, hour, minute, second = (int(g) for g in m.groups()[:6])
    if not (1 <= month <= 12 and 1 <= day <= calendar.monthrange(year, month)[1]):
        return None
    if hour > 23 or minute > 59 or second > 59:
        return None
    seconds = calendar.timegm((year, month, day, hour, minute, second, 0, 0, 0))
    seconds += float("0." + m.group(7)) if m.group(7) else 0.0
    zone = m.group(8)
    if zone != "Z":
        hours, minutes = int(zone[1:3]), int(zone[4:6])
        if hours > 23 or minutes > 59:
            return None
        offset = hours * 3600 + minutes * 60
        seconds -= offset if zone[0] == "+" else -offset
    return seconds


# Commitments and the capture note


def is_commitment(value: Any) -> bool:
    if not isinstance(value, dict):
        return False
    kind = value.get("$custody")
    if not isinstance(value.get("sha256"), str) or not HEX64.fullmatch(value["sha256"]):
        return False
    if kind == "withheld":
        return set(value) == {"$custody", "sha256"}
    if kind == "encrypted":
        if set(value) != {"$custody", "alg", "keyid", "iv", "ciphertext", "tag", "sha256"}:
            return False
        return (
            value["alg"] == "A256GCM"
            and isinstance(value["keyid"], str)
            and bool(HEX64.fullmatch(value["keyid"]))
            and _b64_exact(value["iv"], 12)
            and _b64_exact(value["tag"], 16)
            and _b64_exact(value["ciphertext"])
        )
    return False


_MISSING = object()


def _at(value: Any, path: Iterable[str]) -> Any:
    for segment in path:
        if not isinstance(value, dict) or segment not in value:
            return _MISSING
        value = value[segment]
    return value


def _under(path: list[str], prefix: tuple[str, ...]) -> bool:
    return tuple(path[: len(prefix)]) == prefix


# What every check reads. A capture note may not name these, the object above them, or anything inside them.
# The same rule as `noteProblem` in the TypeScript verifiers.
STRUCTURAL_TOP = {"receiptId", "timestamp", "issuer", "principal", "agent", "delegation", "token", "tool", "authorization", "build", "capture"}
STRUCTURAL_IN = {
    "approval": {"status", "requiredApprovers", "checkedAt", "consumedAt", "approverKeyids", "fields", "channel", "provenance"},
    "request": {"argsDigest", "provenance"},
    "execution": {"status", "resultDigest", "provenance"},
    "policy": {"decision", "reasons", "policyDigest", "enforced", "provenance"},
    "consumed": {"provenance"},
    "session": {"provenance"},
    "model": {"provenance"},
    "operation": {"idempotencyKey", "lookupDigest", "status", "budget", "originalReceiptId", "provenance"},
    "reconciliation": {"original", "lookup"},
    "resultPolicy": {"decision", "reasons", "policyDigest", "enforced", "provenance", "outcome"},
}


def _structural_path(path: list[str]) -> bool:
    head = path[0]
    return (
        head in STRUCTURAL_TOP
        or (head in STRUCTURAL_IN and (len(path) == 1 or path[1] in STRUCTURAL_IN[head]))
        or (head == "facts" and (len(path) <= 2 or path[2] in ("tool", "provenance")))
        or (head == "execution" and len(path) >= 2 and path[1] == "upstream" and (len(path) == 2 or path[2] == "provider"))
        or (head == "execution" and len(path) >= 3 and path[1] == "result" and path[2] == "isError")
        # inside a redaction, only the removed values may be withheld
        or (head == "resultPolicy" and len(path) >= 2 and path[1] == "redaction" and not (len(path) >= 4 and path[2] == "fields"))
    )


def _note_paths(predicate: dict) -> tuple[Optional[list[list[str]]], str]:
    """The capture note's paths, or None and the reason it is malformed."""
    if "capture" not in predicate:
        return [], ""
    note = predicate["capture"]
    if not isinstance(note, dict) or note.get("mode") not in ("digest", "encrypted"):
        return None, "capture note has no mode"
    paths = note.get("withheld")
    if not isinstance(paths, list):
        return None, "capture note has no path list"
    seen = set()
    for path in paths:
        if not isinstance(path, list) or not path or not all(isinstance(s, str) and s for s in path):
            return None, "capture path is not a list of segments"
        if tuple(path) in seen:
            return None, f"capture path {'.'.join(path)} named twice"
        seen.add(tuple(path))
        if any(isinstance(other, list) and len(other) > len(path) and other[: len(path)] == path for other in paths):
            return None, f"capture path {'.'.join(path)} has another withheld path inside it"
        if _structural_path(path):
            return None, f"capture note names structural part {'.'.join(path)}"
    return paths, ""


# Reports


@dataclass
class Check:
    name: str
    ok: bool
    detail: str = ""


@dataclass
class Report:
    checks: list[Check] = field(default_factory=list)
    fields: list[tuple[str, str, str]] = field(default_factory=list)

    @property
    def ok(self) -> bool:
        return all(c.ok for c in self.checks)

    @property
    def failing(self) -> list[str]:
        return [c.name for c in self.checks if not c.ok]

    def add(self, name: str, ok: bool, detail: str = "") -> bool:
        self.checks.append(Check(name, bool(ok), detail))
        return bool(ok)

    def to_dict(self) -> dict:
        return {
            "ok": self.ok,
            "checks": [{"name": c.name, "ok": c.ok, "detail": c.detail} for c in self.checks],
            "fields": [{"field": f, "provenance": p, "value": v} for f, p, v in self.fields],
        }


@dataclass
class Trust:
    issuer: list[PublicKey]
    principal: list[PublicKey] = field(default_factory=list)
    approval: list[PublicKey] = field(default_factory=list)
    upstream: list[PublicKey] = field(default_factory=list)
    log: list[PublicKey] = field(default_factory=list)
    policy: list[PublicKey] = field(default_factory=list)
    provider_secrets: dict = field(default_factory=dict)
    # the IdP trusted to attest approvals: {"issuer": ..., "keys": [the JWKs of its JWKS], "clientId": ... (optional, a pin)}
    idp: Optional[dict] = None
    # a content engine's key for its findings: the facts argsFindings and resultFindings are checked under these when given, else under upstream. Last, so that a call by position keeps its meaning
    findings: list[PublicKey] = field(default_factory=list)
    # the evaluators trusted to sign the test results of agent builds
    evaluator: list[PublicKey] = field(default_factory=list)


# Structure


def _is_str(value: Any) -> bool:
    return isinstance(value, str)


def _label_fault(p: dict) -> str:
    """Empty unless a label is stronger than its evidence (labelProblem in src/verify.ts)."""
    sdk = p["issuer"].get("kind") == "sdk"
    parts = list(p.items())
    for facts in (p.get("facts"), p["resultPolicy"].get("facts") if "resultPolicy" in p else None):
        if isinstance(facts, dict):
            parts += [("fact", fact) for fact in facts.values()]
    for name, part in parts:
        if not isinstance(part, dict) or "provenance" not in part:
            continue
        label = part["provenance"]
        if label not in ("attested", "observed", "claimed"):
            return f"{name} has a provenance that is not attested, observed, or claimed"
        if label == "attested" and name not in ("principal", "delegation", "fact", "policy") and not (name == "agent" and "delegation" in p):
            return f"{name} is labelled attested, and nothing in the receipt attests it"
        if label == "observed" and sdk:
            return f"{name} is labelled observed, and an SDK only claims"
    return ""


def _structural(statement: Any) -> str:
    """Empty when every part the checks read is present and typed, else the fault."""
    if not isinstance(statement, dict) or not isinstance(statement.get("predicate"), dict):
        return "statement has no predicate"
    subject = statement.get("subject")
    if not isinstance(subject, list) or len(subject) != 1 or not isinstance(subject[0], dict):
        return "statement has no single subject"
    if not _is_str(_at(subject[0], ("digest", "sha256"))) or not _is_str(subject[0].get("name")):
        return "subject has no name and sha256 digest"
    p = statement["predicate"]
    paths, fault = _note_paths(p)
    if paths is None:
        return fault
    if not _is_str(p.get("receiptId")):
        return "receiptId is not a string"
    if not isinstance(p.get("issuer"), dict) or not _is_str(p["issuer"].get("keyid")):
        return "issuer keyid is not a string"
    if "strict" in p["issuer"] and not isinstance(p["issuer"]["strict"], bool):
        return "issuer.strict is not a boolean"
    principal = p.get("principal")
    if not isinstance(principal, dict) or principal.get("provenance") not in ("attested", "observed", "claimed"):
        return "principal has no provenance"
    if principal["provenance"] == "attested" and not (_is_str(principal.get("id")) and _is_str(principal.get("keyid"))):
        return "attested principal has no id and keyid"
    if principal["provenance"] == "observed" and not _is_str(principal.get("id")):
        return "observed principal has no id"
    if not isinstance(p.get("agent"), dict) or not _is_str(p["agent"].get("id")):
        return "agent id is not a string"
    if not isinstance(p.get("tool"), dict) or not _is_str(p["tool"].get("name")):
        return "tool name is not a string"
    if "delegation" in p and not (isinstance(p["delegation"], dict) and _is_envelope(p["delegation"].get("envelope"))):
        return "delegation has no envelope"
    if "token" in p and not _is_token_record(p["token"]):
        return "token is not an access token record"
    if "token" in p and "delegation" in p:
        return "a receipt carries a grant or an access token, not both"
    request = p.get("request")
    if not isinstance(request, dict) or "args" not in request or not _is_str(request.get("argsDigest")):
        return "request has no args and argsDigest"
    execution = p.get("execution")
    if not isinstance(execution, dict) or not _is_str(execution.get("status")) or execution["status"] not in STATUSES:
        return "execution status is not a known string"
    if execution["status"] in ("executed", "failed") and not (_is_str(execution.get("resultDigest")) and "result" in execution):
        return "executed call has no result and resultDigest"
    policy = p.get("policy")
    if policy is not None:
        if not isinstance(policy, dict) or policy.get("decision") not in ("allow", "deny"):
            return "policy decision is not allow or deny"
        if not _is_str(policy.get("policyDigest")):
            return "policy has no policyDigest"
        if "enforced" in policy and not isinstance(policy["enforced"], bool):
            return "policy.enforced is not a boolean"
        if not isinstance(policy.get("errors", []), list) and not is_commitment(policy["errors"]):
            return "policy errors is not a list"
    if "authorization" in p:
        a = p["authorization"]
        if not (isinstance(a, dict) and _is_envelope(a.get("envelope")) and _is_envelope(a.get("treeHead")) and _is_inclusion(a.get("inclusion"))):
            return "authorization has no envelope, tree head, and inclusion proof"
    if "build" in p:
        fault = _build_record_fault(p["build"])
        if fault:
            return fault
    if "approval" in p:
        fault = _approval_record_fault(p["approval"])
        if fault:
            return fault
    if "operation" in p:
        fault = _operation_fault(p["operation"])
        if fault:
            return fault
    if "reconciliation" in p:
        r = p["reconciliation"]
        if not (isinstance(r, dict) and isinstance(r.get("original"), dict) and isinstance(r.get("lookup"), dict)):
            return "reconciliation has no original and lookup"
    if "resultPolicy" in p:
        r = p["resultPolicy"]
        if not isinstance(r, dict) or r.get("decision") not in ("allow", "deny") or not isinstance(r.get("reasons"), list) or not _is_str(r.get("policyDigest")):
            return "resultPolicy is not a decision on the result"
        if ("enforced" in r and not isinstance(r["enforced"], bool)) or r.get("provenance") != "observed" or r.get("outcome") not in ("delivered", "withheld", "redacted"):
            return "resultPolicy is not a decision on the result"
        x = r.get("redaction")
        if "redaction" in r and not (isinstance(x, dict) and isinstance(x.get("fields"), dict) and x.get("decision") == "allow" and isinstance(x.get("reasons"), list) and _is_str(x.get("policyDigest"))):
            return "resultPolicy.redaction is not a redaction"
        rf = r.get("facts")
        if "facts" in r and not is_commitment(rf) and not (isinstance(rf, dict) and all(isinstance(f, dict) and isinstance(f.get("tool"), str) for f in rf.values())):
            return "resultPolicy.facts is not a map of facts"
        note = p.get("capture")
        if is_commitment(rf) and not (isinstance(note, dict) and isinstance(note.get("withheld"), list) and ["resultPolicy", "facts"] in note["withheld"]):
            return "resultPolicy.facts is a commitment that the capture note does not name"
    return _label_fault(p)


def _is_token_record(t: Any) -> bool:
    """What the gateway or the door checked of an access token, never the token (isTokenRecord in src/verify.ts)."""
    return (
        isinstance(t, dict)
        and all(_is_str(t.get(k)) for k in ("issuer", "subject", "clientId", "audience", "keyid"))
        and isinstance(t.get("scopes"), list)
        and all(_is_str(x) for x in t["scopes"])
        and parse_instant(t.get("expiresAt")) is not None
        and ("notBefore" not in t or parse_instant(t["notBefore"]) is not None)
        and parse_instant(t.get("issuedAt")) is not None
        and ("jti" not in t or isinstance(t["jti"], str))
        and ("scopePrefix" not in t or isinstance(t["scopePrefix"], str))
        and _is_size(t.get("clockSkewSeconds"))
        and t.get("provenance") == "observed"
    )


def _is_sha256(value: Any) -> bool:
    return _is_str(value) and re.fullmatch(r"[0-9a-f]{64}", value) is not None


def _build_record_fault(b: Any) -> str:
    if (
        not isinstance(b, dict)
        or b.get("status") not in ("tested", "refused")
        or ("digest" in b and not _is_sha256(b["digest"]))
        or ("reason" in b and not _is_str(b["reason"]))
        or ("result" in b and not isinstance(b["result"], dict))
        or parse_instant(b.get("checkedAt")) is None
        or b.get("provenance") != "observed"
    ):
        return "build is not a tested build record"
    if b["status"] == "tested" and ("digest" not in b or "result" not in b):
        return "a tested build has no digest and result"
    return ""


def _build_result(env: Any, keys: list[PublicKey]) -> tuple[Optional[dict], str]:
    """The evaluator's signed result, with exactly its own fields (verifyBuildResult in src/build.ts), or the fault."""
    if not _is_envelope(env) or env["payloadType"] != BUILD_RESULT:
        return None, "it is not a build result"
    if not dsse_signers(env, keys):
        return None, "no trusted evaluator key signed it"
    r = dsse_payload(env)
    fields = {"version", "build", "suite", "resultsDigest", "passed", "failed", "issuedAt", "expiresAt"}
    if not (
        isinstance(r, dict)
        and set(r) == fields
        and r["version"] == "0.1"
        and _is_sha256(r["build"])
        and isinstance(r["suite"], dict)
        and set(r["suite"]) == {"name", "digest"}
        and _is_str(r["suite"]["name"])
        and r["suite"]["name"]
        and _is_sha256(r["suite"]["digest"])
        and _is_sha256(r["resultsDigest"])
        and _is_size(r["passed"])
        and _is_size(r["failed"])
        and parse_instant(r["issuedAt"]) is not None
        and parse_instant(r["expiresAt"]) is not None
        and parse_instant(r["expiresAt"]) > parse_instant(r["issuedAt"])
    ):
        return None, "it is malformed"
    return r, ""


def _build_checks(p: dict, trust: Trust, add, forwarded: bool) -> None:
    """The build the grant names passed its tests (buildChecks in src/verify.ts)."""
    if "build" not in p:
        return
    b = p["build"]
    tested = b["status"] == "tested"
    add("tested build consistent with execution", p["issuer"].get("kind") == "gateway" and (not forwarded or tested), "" if tested else f"build refused: {b.get('reason', 'not tested')}")
    if not tested:
        return
    links = _delegation_chain(_at(p, ("delegation", "envelope")), trust.principal)[0] if "delegation" in p and "token" not in p else None
    add("tested build is the grant's build", links is not None and len(links) == 1 and links[0].get("build") == b["digest"], "what was registered and tested, not what is running")
    r, fault = _build_result(b["result"], trust.evaluator)
    add("build result signature (evaluator key)", r is not None, fault if trust.evaluator else "give the evaluator's public key (--evaluator-key) to check it")
    if r is None:
        return
    at, called = parse_instant(b["checkedAt"]), parse_instant(p.get("timestamp"))
    in_force = called is not None and called <= at and parse_instant(r["issuedAt"]) <= at < parse_instant(r["expiresAt"])
    add("build result passing and in force", r["build"] == b["digest"] and r["passed"] > 0 and r["failed"] == 0 and in_force, f"{r['passed']} passed, {r['failed']} failed in {r['suite']['name']}")


def _approval_record_fault(a: Any) -> str:
    if not isinstance(a, dict):
        return "approval is not a record"
    if a.get("status") not in ("approved", "denied"):
        return "approval status is not approved or denied"
    if a.get("requiredApprovers") not in (1, 2) or isinstance(a.get("requiredApprovers"), bool):
        return "approval requiredApprovers is not 1 or 2"
    ids = a.get("approverKeyids")
    if not isinstance(ids, list) or not all(_is_str(k) for k in ids):
        return "approval approverKeyids is not a list of strings"
    if parse_instant(a.get("checkedAt")) is None:
        return "approval checkedAt is not a time with an offset"
    if "consumedAt" in a and parse_instant(a["consumedAt"]) is None:
        return "approval consumedAt is not a time with an offset"
    if a.get("provenance") != "observed":
        return "approval provenance is not observed"
    if "fields" in a and not (isinstance(a["fields"], dict) and all(k in ACTION_FIELDS and _is_str(v) and v for k, v in a["fields"].items())):
        return "approval fields is not a map of names"
    if "idp" in a:
        i = a["idp"]
        if not (
            isinstance(i, dict)
            and i.get("attestedBy") == "idp-key"
            and all(_is_str(i.get(k)) and i[k] for k in ("issuer", "clientId", "approver"))
            and ("subject" not in i or (_is_str(i["subject"]) and i["subject"]))
            and i.get("binding") in ("authorization_details", "binding_message")
            and _is_str(i.get("actionDigest"))
            and HEX64.fullmatch(i["actionDigest"])
            and ("token" not in i or _is_str(i["token"]))
        ):
            return "approval idp is not an IdP approval record"
        if "envelope" in a:
            return "an approval the IdP attested carries no approval envelope"
    if "channel" in a:
        c = a["channel"]
        asked = parse_instant(c.get("askedAt")) if isinstance(c, dict) else None
        expires = parse_instant(c.get("expiresAt")) if isinstance(c, dict) else None
        if not (
            isinstance(c, dict)
            and c.get("observedBy") == "gateway"
            and c.get("via") in ("slack", "jira", "servicenow")
            and _is_str(c.get("ref"))
            and re.fullmatch(r"[A-Za-z0-9._/-]{1,200}", c["ref"])
            and isinstance(c.get("answeredBy"), list)
            and all(_is_str(x) and re.fullmatch(r"[A-Za-z0-9:_-]{1,128}", x) for x in c["answeredBy"])
            and len(set(c["answeredBy"])) == len(c["answeredBy"])
            and asked is not None
            and expires is not None
            and asked < expires
        ):
            return "approval channel is not a channel approval record"
        if "envelope" in a or "idp" in a:
            return "an approval observed in a channel carries no approval envelope or IdP token"
    return ""


# Approval payloads

APPROVAL_FIELDS = {"version", "approvalId", "principal", "agent", "tool", "argsDigest", "amount", "currency", "beneficiary", "issuedAt", "expiresAt"}
ACTION_FIELDS = ("amount", "currency", "beneficiary")


def _approval_payload_fault(payload: Any) -> str:
    if not isinstance(payload, dict):
        return "approval payload is not an object"
    unknown = set(payload) - APPROVAL_FIELDS
    if unknown:
        return f"approval payload has unknown field {sorted(unknown)[0]}"
    if payload.get("version") != "0.1":
        return "approval version is not 0.1"
    if not (_is_str(payload.get("approvalId")) and UUID.match(payload["approvalId"])):
        return "approvalId is not a UUID"
    for name in ("principal", "agent", "tool"):
        if not _is_str(payload.get(name)):
            return f"approval {name} is not a string"
    if not (_is_str(payload.get("argsDigest")) and HEX64.fullmatch(payload["argsDigest"])):
        return "approval argsDigest is not a sha256"
    if "amount" in payload:
        amount = payload["amount"]
        if isinstance(amount, bool) or not isinstance(amount, int) or abs(amount) > MAX_SAFE_INTEGER:
            return "approval amount is not a safe integer"
    for name in ("currency", "beneficiary"):
        if name in payload and not (_is_str(payload[name]) and payload[name]):
            return f"approval {name} is not a nonempty string"
    issued, expires = parse_instant(payload.get("issuedAt")), parse_instant(payload.get("expiresAt"))
    if issued is None or expires is None:
        return "approval window is not two valid times with offsets"
    if expires <= issued:
        return "approval expires before it is issued"
    return ""


def _within(t: float, payload: dict) -> bool:
    return parse_instant(payload["issuedAt"]) <= t < parse_instant(payload["expiresAt"])


# Delegations


def _delegation_chain(env: Any, principal_keys: list[PublicKey]) -> tuple[Optional[list[dict]], str, list[str]]:
    """The grant's links leaf first, with the principal's signing keyid, or None and the fault."""
    links: list[dict] = []
    envelopes: list[Any] = []
    current = env
    while True:
        if len(links) == MAX_CHAIN_DEPTH:
            return None, f"chain deeper than {MAX_CHAIN_DEPTH} delegations", []
        if not _is_envelope(current) or current["payloadType"] != DELEGATION:
            return None, "a link is not a delegation envelope", []
        payload = dsse_payload(current)
        fault = _delegation_payload_fault(payload)
        if fault:
            return None, fault, []
        links.append(payload)
        envelopes.append(current)
        if "parent" not in payload:
            break
        current = payload["parent"]
    root_signers = dsse_first_signer(envelopes[-1], principal_keys)
    if not root_signers:
        return None, "the root grant is not signed by a trusted principal key", []
    for child, child_env, parent in zip(links, envelopes, links[1:]):
        if not _is_str(parent.get("agentKey")):
            return None, f"{parent['agent']} names no key to delegate with", root_signers
        try:
            delegator = load_public_key(parent["agentKey"])
        except ValueError:
            return None, f"{parent['agent']}'s key is not an Ed25519 public key", root_signers
        if not dsse_first_signer(child_env, [delegator]):
            return None, f"the grant to {child['agent']} is not signed by {parent['agent']}'s key", root_signers
        if not set(child["scopes"]) <= set(parent["scopes"]):
            return None, f"the grant to {child['agent']} holds a scope {parent['agent']} lacks", root_signers
        if not (parse_instant(parent["issuedAt"]) <= parse_instant(child["issuedAt"]) and parse_instant(child["expiresAt"]) <= parse_instant(parent["expiresAt"])):
            return None, f"the grant to {child['agent']} is outside {parent['agent']}'s window", root_signers
        if child["principal"] != parent["principal"]:
            return None, f"the grant to {child['agent']} names another principal", root_signers
    for link in links:
        fault = _did_key_fault(link)
        if fault:
            return None, f"{link['agent']}: {fault}", root_signers
    return links, "", root_signers


_BASE58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
_P25519 = 2**255 - 19
_SMALL_ORDER_Y = {0, 1, _P25519 - 1, 0x7A03AC9277FDC74EC6CC392CFA53202A0F67100D760B3CBA4FD84D3D706A17C7, 0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826}


def _weak_ed25519(raw: bytes) -> bool:
    """Mirrors weakEd25519Fault in the package: 32 key bytes whose signatures anyone could forge."""
    y = int.from_bytes(raw, "little") & ((1 << 255) - 1)
    if y >= _P25519 or y in _SMALL_ORDER_Y:
        return True
    d = (-121665 * pow(121666, _P25519 - 2, _P25519)) % _P25519
    x2 = (y * y - 1) * pow(d * y * y + 1, _P25519 - 2, _P25519) % _P25519
    return x2 != 0 and pow(x2, (_P25519 - 1) // 2, _P25519) != 1


def _did_key_fault(link: dict) -> str:
    """Why a grant's did:key agent does not check out: it names no Ed25519 key, or not the key in agentKey."""
    did = link["agent"]
    if not did.startswith("did:key:"):
        return ""
    text = did[9:]
    n = 0
    # a leading "1" is a zero byte, and an Ed25519 did:key starts with 0xed
    if len(did) <= 100 and did[8:9] == "z" and not text.startswith("1") and all(c in _BASE58 for c in text):
        for c in text:
            n = n * 58 + _BASE58.index(c)
    raw = n.to_bytes((n.bit_length() + 7) // 8, "big")
    if len(raw) != 34 or raw[:2] != b"\xed\x01" or _weak_ed25519(raw[2:]):
        return "the did:key agent does not decode to an Ed25519 key"
    if "agentKey" not in link:
        return ""
    try:
        key = load_public_key(link["agentKey"]).key
    except (ValueError, AttributeError, TypeError):
        return "agentKey is not an Ed25519 public key"
    if key.public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw) != raw[2:]:
        return "agentKey is not the key the did:key agent names"
    return ""


def _delegation_payload_fault(payload: Any) -> str:
    if not isinstance(payload, dict) or payload.get("version") != "0.1":
        return "grant is not a version 0.1 delegation"
    if not (_is_str(payload.get("principal")) and _is_str(payload.get("agent"))):
        return "grant has no principal and agent"
    if not (isinstance(payload.get("scopes"), list) and all(_is_str(s) for s in payload["scopes"])):
        return "grant scopes is not a list of tool names"
    if parse_instant(payload.get("issuedAt")) is None or parse_instant(payload.get("expiresAt")) is None:
        return "grant window is not two valid times with offsets"
    return ""


# Tree heads


def _tree_head(env: Any, trust: Trust, report: Report, prefix: str = "") -> Optional[dict]:
    payload = dsse_payload(env)
    signer = ""
    if _is_envelope(env) and env["payloadType"] == TREEHEAD and isinstance(payload, dict):
        # a reader who gives log keys accepts a tree head under those keys only; the issuer keys vouch for a tree
        # head only when no log key is given
        log_signers = dsse_first_signer(env, trust.log)
        issuer_signers = [] if trust.log else dsse_first_signer(env, trust.issuer)
        signer = f"log key {log_signers[0][:12]}" if log_signers else f"issuer key {issuer_signers[0][:12]}" if issuer_signers else ""
    ok = bool(signer) and _is_size(payload.get("treeSize")) and _is_str(payload.get("rootHash")) and bool(HEX64.fullmatch(payload["rootHash"]))
    report.add(prefix + "tree head signature", ok, f"signed by the {signer}" if ok else "no trusted log key signed this tree head" if trust.log else "no trusted issuer key signed this tree head")
    return payload if ok else None


def _inclusion(leaf: bytes, inclusion: dict, head: dict) -> bool:
    root = root_from_inclusion(inclusion["leafIndex"], inclusion["treeSize"], leaf_hash(leaf), _hashes(inclusion["hashes"]))
    return root is not None and root.hex() == head["rootHash"]


# The bundle


def verify_bundle(
    bundle: Any,
    trust: Trust,
    *,
    log: Optional[list] = None,
    log_id: Optional[str] = None,
    require_strict: bool = False,
) -> Report:
    report = Report()
    _verify(bundle, trust, report, log=log, log_id=log_id, require_strict=require_strict, prefix="")
    return report


def _verify(bundle: Any, trust: Trust, report: Report, *, log, log_id, require_strict, prefix: str, nested: bool = False) -> None:
    def add(name: str, ok: bool, detail: str = "") -> bool:
        return report.add(prefix + name, ok, detail)

    env = bundle.get("envelope") if isinstance(bundle, dict) else None
    signers = dsse_first_signer(env, trust.issuer)
    # as dsseVerify does, a signed payload that is not JSON fails the signature check
    statement = dsse_payload(env) if signers else None
    if not add("receipt signature (issuer key)", statement is not None, f"signed by {signers[0][:12]}" if statement is not None else "payload is not JSON" if signers else "no trusted issuer key signed this envelope"):
        return
    typed = env["payloadType"] == IN_TOTO and isinstance(statement, dict) and statement.get("_type") == STATEMENT_TYPE and statement.get("predicateType") == RECEIPT_PREDICATE
    if not add("receipt payload type", typed, "" if typed else "not an in-toto statement with the receipt predicate type"):
        return
    fault = _structural(statement)
    if not isinstance(bundle.get("treeHead"), dict) or not _is_inclusion(bundle.get("inclusion")):
        fault = fault or "bundle has no tree head and inclusion proof"
    if not add("structural parts in clear", not fault, fault):
        return

    p = statement["predicate"]
    paths, _ = _note_paths(p)
    status = p["execution"]["status"]
    reconciliation = "reconciliation" in p
    forwarded = status in FORWARDED

    kind = p["issuer"].get("kind")
    add("issuer kind is known", kind in ("gateway", "sdk", "door", "egress", "guardian"), str(kind))
    add("issuer keyid matches signer", p["issuer"]["keyid"] in signers, p["issuer"]["keyid"][:12])
    if kind == "gateway":
        # an access token's checks stand in for the delegation's
        if "token" not in p:
            add("gateway receipt carries a delegation", "delegation" in p)
        add("gateway receipt carries a policy decision", isinstance(p.get("policy"), dict))
    if kind == "door":
        add("door receipt carries a policy decision", isinstance(p.get("policy"), dict))
        # in authz mode the door answers a proxy's check and relays nothing: the receipt is a decision, never a result
        if p["issuer"].get("framework") == "authz":
            authz_policy = p.get("policy") if isinstance(p.get("policy"), dict) else None
            authz_decision = authz_policy.get("decision") if authz_policy else None
            authz_decided = status == "withheld" or (status == "denied" and authz_decision == "deny")
            add("door authz decided, relayed nothing", authz_decided, f"{authz_decision}; a decision for the proxy, which relays: the door saw neither the body nor the origin's answer" if authz_decided else f"the receipt says {status} with a policy {authz_decision or 'absent'}")
    if kind == "guardian":
        # a Guardian decides and carries out nothing: an allow is withheld (nothing forwarded), a deny is denied
        policy = p.get("policy") if isinstance(p.get("policy"), dict) else None
        add("guardian receipt carries a policy decision", policy is not None)
        decision = policy.get("decision") if policy else None
        decided = decision == "deny" if status == "denied" else status == "withheld" and decision == "allow"
        add("guardian decided, executed nothing", decided, f"{decision}; the agent asked, reports the call itself, and is trusted to honor the answer" if decided else f"the receipt says {status} with a policy {decision or 'absent'}")
    if kind == "egress":
        # where a connection around the gateway went and how much, never what was sent; the agent is only as good as
        # the proxy credential the witness checked
        add("egress receipt carries a policy decision", isinstance(p.get("policy"), dict))
        facts = p.get("facts") if isinstance(p.get("facts"), dict) else {}
        dest = facts.get("destination") if isinstance(facts.get("destination"), dict) else {}
        seen = dest.get("value") if isinstance(dest.get("value"), dict) else {}
        host, port = seen.get("host"), seen.get("port")
        name = None
        if isinstance(host, str) and isinstance(port, int) and not isinstance(port, bool):
            name = f"[{host}]:{port}" if ":" in host else f"{host}:{port}"
        tool = p.get("tool") if isinstance(p.get("tool"), dict) else {}
        add("egress destination observed", tool.get("provenance") == "observed" and dest.get("provenance") == "observed" and name == tool.get("name"), str(tool.get("name")))
        agent = p.get("agent") if isinstance(p.get("agent"), dict) else {}
        add("egress relayed only for a checked agent", not forwarded or agent.get("provenance") == "observed", str(agent.get("id")))
        add("egress open committed before relaying", not forwarded or isinstance(p.get("authorization"), dict))
        reached = status in ("executed", "failed")
        host_s = host if isinstance(host, str) else ""
        literal = _address(host_s)
        result = p["execution"].get("result") if reached else None
        peer = result.get("peer") if isinstance(result, dict) else None
        if literal is not None:
            # an IP literal is the action itself: the peer must be that very address
            peer_ok = isinstance(peer, str) and _address(peer) == literal
        else:
            peer_ok = isinstance(peer, str) and not _internal_address(peer)
        add("egress peer matches the destination", not reached or peer_ok, f"{host_s} reached {peer}")

    _delegation_checks(p, trust, add, forwarded and not reconciliation)
    _build_checks(p, trust, add, forwarded)
    approval_withheld = ["approval", "envelope"] in paths
    args_withheld = any(_under(path, ("request", "args")) for path in paths)
    if "approval" in p:
        _approval_checks(p, trust, add, forwarded, approval_withheld, args_withheld)
    _digest_checks(statement, paths, add)
    _fact_attestation_checks(p, paths, trust, add)
    _result_fact_checks(p, trust, add)
    _policy_attestation_check(p, paths, trust, add)
    _upstream_checks(p, paths, trust, add)

    policy = p.get("policy")
    if isinstance(policy, dict):
        decision, enforced = policy["decision"], policy.get("enforced", True)
        if decision == "allow":
            consistent, detail = status != "denied", "allow"
        elif enforced:
            consistent, detail = status == "denied", "enforced deny"
        else:
            consistent, detail = status != "denied", "observe mode, not enforced"
        add("policy decision consistent with execution", consistent, f"{detail}, {status}")
        add("no policy errors on an allow", decision != "allow" or not policy.get("errors"))

    decided = p.get("resultPolicy")
    if isinstance(decided, dict):
        # A result is decided on only once the call ran. The agent got the result on an allow, or on a deny that observe
        # mode did not enforce; an enforced deny withheld it, or removed at least one field before the policy allowed the rest.
        outcome, enforced = decided["outcome"], decided.get("enforced", True)
        removed = len(decided["redaction"]["fields"]) if "redaction" in decided else 0
        errors = is_commitment(decided.get("errors")) or (isinstance(decided.get("errors"), list) and len(decided["errors"]) > 0)
        if outcome == "delivered":
            consistent = "redaction" not in decided and (not errors if decided["decision"] == "allow" else enforced is False)
        else:
            consistent = decided["decision"] == "deny" and enforced is not False and ("redaction" not in decided if outcome == "withheld" else removed > 0)
        add("result decision consistent with outcome", status in ("executed", "failed") and consistent, f"{decided['decision']} -> {outcome}, {status}")
        # What the agent did not get is a commitment the note names, never in clear: the result but for its error flag, what
        # the upstream wrote beside it but for the provider's name, the decision's error text, and each removed field.
        if outcome in ("withheld", "redacted"):

            def committed(path: list) -> bool:
                value: Any = p
                for key in path:
                    value = value.get(key) if isinstance(value, dict) else None
                return path in paths and is_commitment(value)

            res = p["execution"].get("result")
            upstream = p["execution"].get("upstream")
            in_clear: list = []
            if not committed(["execution", "result"]):
                if isinstance(res, dict):
                    in_clear += [f"execution.result.{k}" for k, v in res.items() if (not isinstance(v, bool) if k == "isError" else not committed(["execution", "result", k]))]
                else:
                    in_clear.append("execution.result")
            if isinstance(upstream, dict):
                in_clear += [f"execution.upstream.{k}" for k in upstream if k != "provider" and not committed(["execution", "upstream", k])]
            if not (decided.get("errors") == [] or committed(["resultPolicy", "errors"])):
                in_clear.append("resultPolicy.errors")
            if "redaction" in decided:
                in_clear += [f"resultPolicy.redaction.fields.{f}" for f in decided["redaction"]["fields"] if not committed(["resultPolicy", "redaction", "fields", f])]
            if "facts" in decided and not committed(["resultPolicy", "facts"]):
                in_clear.append("resultPolicy.facts")
            add("result kept from the agent is withheld", not in_clear, f"in clear: {', '.join(in_clear)}" if in_clear else f"the result{f' and {removed} removed field(s)' if removed else ''} committed")

    if "operation" in p:
        _operation_checks(p, kind, status, reconciliation, add)
    if "authorization" in p:
        _authorization_checks(statement, bundle, trust, add, forwarded, log, log_id)
    if reconciliation and not nested:
        _reconciliation_checks(p, bundle, trust, report, add, prefix, log, log_id, require_strict)

    if require_strict:
        _strict_checks(p["issuer"], bundle["treeHead"], trust, add)
        add("strict: call precommitted before forwarding", not forwarded or reconciliation or "authorization" in p, status)

    head = _tree_head(bundle["treeHead"], trust, report, prefix)
    if head is None:
        return
    if log_id is not None:
        add("tree head names the expected log", head.get("log") == log_id, str(head.get("log")))
    inclusion = bundle["inclusion"]
    add("tree head matches inclusion proof size", inclusion["treeSize"] == head["treeSize"], f"{inclusion['treeSize']} / {head['treeSize']}")
    add("log inclusion proof", _inclusion(_utf8(canonical_json(env)), inclusion, head), f"leaf {inclusion['leafIndex']} of {inclusion['treeSize']}")
    if log is not None:
        add("log file root matches tree head", _in_log_copy(log, head), f"{len(log)} lines")


def _in_log_copy(log: list, head: dict) -> bool:
    hashes = [_log_leaf(line) for line in log[: head["treeSize"]]]
    return len(hashes) == head["treeSize"] and None not in hashes and tree_root(hashes).hex() == head["rootHash"]


def _log_leaf(line: Any) -> Optional[bytes]:
    if isinstance(line, str):
        return leaf_hash(_utf8(line))
    if isinstance(line, dict):
        # a leaf appended by hash, or a leaf that retention replaced by its hash
        for key in ("pruned", "hash"):
            if _is_str(line.get(key)) and HEX64.fullmatch(line[key]):
                return bytes.fromhex(line[key])
    return None


def _token_binds(p: dict) -> bool:
    """The principal and the agent are oauth: and the token's subject and client, observed, on a gateway or door receipt."""
    t = p["token"]
    return (
        p["issuer"].get("kind") in ("gateway", "door")
        and p["principal"]["provenance"] == "observed"
        and p["principal"]["id"] == "oauth:" + t["subject"]
        and p["agent"].get("provenance") == "observed"
        and p["agent"]["id"] == "oauth:" + t["clientId"]
    )


def _token_scope(t: dict, tool: str) -> str:
    """The scope that names a tool, or at the door a route (scopeOf in src/access-token.ts)."""
    return t.get("scopePrefix", "") + tool


def _token_valid_at(t: dict, at: Optional[float]) -> bool:
    """Inside [notBefore, expiresAt), widened by the clock skew the issuer allowed (accessTokenProblem in src/access-token.ts)."""
    if at is None:
        return False
    skew = t["clockSkewSeconds"]
    return ("notBefore" not in t or at >= parse_instant(t["notBefore"]) - skew) and at < parse_instant(t["expiresAt"]) + skew


def _token_checks(p: dict, add, must_be_in_window: bool) -> None:
    # the gateway or the door checked the authorisation server's signature; the receipt does not hold the token, so no reader can again
    t = p["token"]
    add("access token binds principal and agent", _token_binds(p), f"subject {t['subject']}, client {t['clientId']}, from {t['issuer']}")
    at = parse_instant(p.get("timestamp"))
    inside = _token_valid_at(t, at)
    if inside or not must_be_in_window:
        add("access token valid at receipt time", at is not None, "" if inside else "outside the window, but the call was not forwarded")
    else:
        add("access token valid at receipt time", False, "a forwarded call outside the token's window")
    if p["execution"]["status"] in ("executed", "failed"):
        add("executed tool within token scope", _token_scope(t, p["tool"]["name"]) in t["scopes"], _token_scope(t, p["tool"]["name"]))


def _delegation_checks(p: dict, trust: Trust, add, must_be_in_window: bool) -> None:
    if "token" in p:
        _token_checks(p, add, must_be_in_window)
        return
    if "delegation" not in p:
        add("principal is claimed, not attested", p["principal"]["provenance"] == "claimed" and p["agent"].get("provenance") != "attested")
        return
    env = p["delegation"]["envelope"]
    links, fault, root_signers = _delegation_chain(env, trust.principal)
    if links is None:
        add("delegation signature (principal key)", False, fault)
        if isinstance(dsse_payload(env), dict) and "parent" in dsse_payload(env):
            add("delegation chain to the principal", False, fault)
        return
    leaf, root = links[0], links[-1]
    add("delegation signature (principal key)", True, f"signed by {root_signers[0][:12]}")
    if len(links) > 1:
        add("delegation chain to the principal", True, " <- ".join(link["agent"] for link in links))
    principal = p["principal"]
    binds = (
        principal["provenance"] == "attested"
        and leaf["principal"] == principal["id"] == root["principal"]
        and leaf["agent"] == p["agent"]["id"]
        and principal["keyid"] in root_signers
    )
    add("delegation binds principal and agent", binds)
    t = parse_instant(p.get("timestamp"))
    issued = max(parse_instant(link["issuedAt"]) for link in links)
    expires = min(parse_instant(link["expiresAt"]) for link in links)
    inside = t is not None and issued <= t < expires
    if inside or not must_be_in_window:
        add("delegation valid at receipt time", t is not None, "" if inside else "outside the window, but the call was not forwarded")
    else:
        add("delegation valid at receipt time", False, "a forwarded call outside the grant's window")
    if p["execution"]["status"] in ("executed", "failed"):
        add("executed tool within delegated scope", p["tool"]["name"] in leaf["scopes"], p["tool"]["name"])


def _strict_checks(issuer: dict, tree_head: Any, trust: Trust, add) -> None:
    add("strict mode in force", issuer.get("kind") == "gateway" and issuer.get("strict") is True)
    # strict mode logs to a log that the operator does not run, and only that log's key shows that a tree head is its own
    # a tree head whose payload does not parse is no tree head, whoever signed it
    by_log_key = bool(dsse_first_signer(tree_head, trust.log)) and dsse_payload(tree_head) is not None
    add("strict: tree head signed by a log key", by_log_key, "" if by_log_key else "none of the given log keys signed the tree head" if trust.log else "give the public key of the gateway's remote log (--log-key); an issuer key does not show that the log is remote")


def _approval_binds(payload: dict, p: dict, fields: dict, args_withheld: bool) -> bool:
    """The principal, agent, and tool, and with the arguments in clear, their digest and the action fields, as the approval names them."""
    args = p["request"]["args"]
    binds = payload["principal"] == p["principal"].get("id") and payload["agent"] == p["agent"]["id"] and payload["tool"] == p["tool"]["name"]
    if not args_withheld:
        binds = binds and payload["argsDigest"] == digest(args) and isinstance(args, dict)
        for name in ACTION_FIELDS:
            source = fields.get(name, name)
            if name in payload or (isinstance(args, dict) and source in args):
                binds = binds and isinstance(args, dict) and args.get(source, _MISSING) == payload.get(name, _MISSING)
    return binds


def _signed_approval(a: dict, trust: Trust) -> Optional[dict]:
    """The approval statement, when its envelope carries enough trusted signatures; otherwise None."""
    env = a.get("envelope")
    payload = dsse_payload(env) if _is_envelope(env) and env["payloadType"] == APPROVAL else None
    if payload is None or _approval_payload_fault(payload):
        return None
    return payload if len(dsse_signers(env, trust.approval)) >= a["requiredApprovers"] else None


def _approval_checks(p: dict, trust: Trust, add, forwarded: bool, envelope_withheld: bool, args_withheld: bool) -> None:
    a = p["approval"]
    ids = a["approverKeyids"]
    if not forwarded:
        add("approval consistent with execution", True, f"a refusal ({p['execution']['status']}) records the approval without endorsing it")
        return
    if "channel" in a:
        _channel_approval_checks(p, add)
        return
    if "idp" in a:
        _idp_approval_checks(p, trust, add, args_withheld)
        return

    payload = None
    if envelope_withheld:
        add("approval signatures (human keys)", args_withheld, "committed, not checked" if args_withheld else "the envelope is withheld beside arguments in clear")
    else:
        env = a.get("envelope")
        payload = dsse_payload(env) if _is_envelope(env) and env["payloadType"] == APPROVAL else None
        fault = _approval_payload_fault(payload) if payload is not None else "no approval envelope"
        signers = dsse_signers(env, trust.approval) if not fault else []
        enough = len(signers) >= a["requiredApprovers"]
        # an approver key id counts only when it names a trusted signature that verified over this approval
        named = len(set(ids)) >= a["requiredApprovers"] and set(ids) <= set(signers)
        add("approval signatures (human keys)", not fault and enough and named, fault or (f"{len(signers)} of {a['requiredApprovers']} trusted approvers" if named else "an approver key id names no verified signature"))
        if fault:
            payload = None

    consumed = parse_instant(a.get("consumedAt"))
    checked = parse_instant(a["checkedAt"])
    if payload is not None:
        binds = _approval_binds(payload, p, a.get("fields", {}), args_withheld) and (consumed is None or _within(consumed, payload))
        add("approval payload binding", binds, "committed arguments" if args_withheld else "")
        times = [t for t in (checked, consumed) if t is not None]
        add("approval valid at forward time", all(_within(t, payload) for t in times))
    elif envelope_withheld:
        add("approval payload binding", True, "committed, not checked")
        add("approval valid at forward time", True, "committed, not checked")

    consistent = (
        a["status"] == "approved"
        and consumed is not None
        and checked is not None
        and checked <= consumed
        and parse_instant(p.get("timestamp")) is not None
        and parse_instant(p["timestamp"]) <= checked
        and len(set(ids)) == len(ids) >= a["requiredApprovers"]
    )
    add("approval consistent with execution", consistent)


# Approvals answered in Slack, Jira, or ServiceNow: the gateway's observation, which no approver's or IdP's key attests.
CHANNEL_CLOCK_SKEW_SECONDS = 60
CHANNEL_NAMES = {"slack": "Slack", "jira": "Jira", "servicenow": "ServiceNow"}
CHANNEL_BINDING_DETAIL = "only the gateway's record ties the answer to this call: nothing the approver signed names it"


def _channel_in_window(c: dict, times: list) -> bool:
    return all(parse_instant(c["askedAt"]) - CHANNEL_CLOCK_SKEW_SECONDS <= t < parse_instant(c["expiresAt"]) for t in times)


def _channel_approval_checks(p: dict, add) -> None:
    a = p["approval"]
    c = a["channel"]
    consumed = parse_instant(a.get("consumedAt"))
    checked = parse_instant(a["checkedAt"])
    if a["status"] == "approved":
        enough = len(c["answeredBy"]) >= a["requiredApprovers"]
        add("approval answer (observed by the gateway)", enough, f"answered in {CHANNEL_NAMES[c['via']]} by {', '.join(c['answeredBy'])}; observed by the gateway only: no approver's or IdP's signature attests it" if enough else "fewer people answered than the approval requires")
        add("approval payload binding not checked", True, CHANNEL_BINDING_DETAIL)
        times = [t for t in (checked, consumed) if t is not None]
        add("approval valid at forward time", _channel_in_window(c, times), f"{c['askedAt']} .. {c['expiresAt']}")
    consistent = (
        a["status"] == "approved"
        and consumed is not None
        and checked is not None
        and checked <= consumed
        and parse_instant(p.get("timestamp")) is not None
        and parse_instant(p["timestamp"]) <= checked
        and a["approverKeyids"] == []
        and len(c["answeredBy"]) >= a["requiredApprovers"]
    )
    add("approval consistent with execution", consistent)


# Approvals the enterprise IdP attested: its signed ID token, checked against its keys (RS256 or ES256 only).

IDP_ACTION_TYPE = "application/vnd.agent-custody.approval-action+json"
IDP_CLOCK_SKEW_SECONDS = 60
LAST_TIME = 253402300799
JWS_SEGMENT = re.compile(r"[A-Za-z0-9_-]+")


def _segment(s: Any) -> bool:
    return isinstance(s, str) and JWS_SEGMENT.fullmatch(s) is not None and len(s) % 4 != 1


def _b64url(s: str) -> bytes:
    return base64.urlsafe_b64decode(s + "=" * (-len(s) % 4))


def _idp_key_usable(k: Any, alg: str, kid: Optional[str]) -> bool:
    """A key with a small RSA exponent or modulus, or off the P-256 curve, would let a forger sign."""
    if not isinstance(k, dict) or ("use" in k and k["use"] != "sig") or ("alg" in k and k["alg"] != alg):
        return False
    if "key_ops" in k and not (isinstance(k["key_ops"], list) and "verify" in k["key_ops"]):
        return False
    if kid is not None and k.get("kid", _MISSING) != kid:
        return False
    if alg == "RS256":
        return k.get("kty") == "RSA" and k.get("e") == "AQAB" and _segment(k.get("n")) and int.from_bytes(_b64url(k["n"]), "big").bit_length() >= 2048
    return k.get("kty") == "EC" and k.get("crv") == "P-256" and _segment(k.get("x")) and _segment(k.get("y")) and len(_b64url(k["x"])) == 32 and len(_b64url(k["y"])) == 32


def _idp_verifies(k: dict, alg: str, data: bytes, sig: bytes) -> bool:
    big = lambda b: int.from_bytes(b, "big")  # noqa: E731
    try:
        if alg == "RS256":
            rsa.RSAPublicNumbers(big(_b64url(k["e"])), big(_b64url(k["n"]))).public_key().verify(sig, data, padding.PKCS1v15(), hashes.SHA256())
            return True
        if len(sig) != 64:
            return False
        key = ec.EllipticCurvePublicNumbers(big(_b64url(k["x"])), big(_b64url(k["y"])), ec.SECP256R1()).public_key()
        key.verify(utils.encode_dss_signature(big(sig[:32]), big(sig[32:])), data, ec.ECDSA(hashes.SHA256()))
        return True
    except Exception:
        return False


def _idp_token(record: dict, pin: Optional[dict]) -> tuple[Optional[dict], str, Optional[str], float, float]:
    """The token's claims when it verifies under the trusted IdP's keys, for its issuer and the pinned client or the record's, else None and the fault; its kid; its window."""
    if not isinstance(pin, dict):
        return None, "no IdP is trusted; give its issuer and public keys (--idp-issuer, --idp-keys) to check it", None, 0, 0
    if record.get("issuer") != pin.get("issuer"):
        return None, "the approval names another IdP than the trusted one", None, 0, 0
    if "clientId" in pin and record.get("clientId") != pin["clientId"]:
        return None, "the approval names another client than the trusted one", None, 0, 0
    issuer, client, keys = pin["issuer"], pin.get("clientId", record.get("clientId")), pin.get("keys") or []
    token = record.get("token")
    try:
        if not isinstance(token, str):
            return None, "the IdP approval carries no token", None, 0, 0
        parts = token.split(".")
        if len(parts) != 3 or not all(_segment(x) for x in parts):
            return None, "the IdP token is not a compact JWS", None, 0, 0
        header = parse_json(_b64url(parts[0]).decode("utf-8"))
        if not isinstance(header, dict) or header.get("alg") not in ("RS256", "ES256"):
            return None, "the IdP token is not signed with RS256 or ES256", None, 0, 0
        if "crit" in header:
            return None, "the IdP token names critical header parameters", None, 0, 0
        if "kid" in header and not _is_str(header["kid"]):
            return None, "the IdP token's kid is not a string", None, 0, 0
        alg, kid = header["alg"], header.get("kid")
        data, sig = f"{parts[0]}.{parts[1]}".encode("ascii"), _b64url(parts[2])
        if not any(_idp_key_usable(k, alg, kid) and _idp_verifies(k, alg, data, sig) for k in keys):
            return None, "no key of the IdP verifies the token" if keys else "no key of the IdP was given", kid, 0, 0
        claims = parse_json(_b64url(parts[1]).decode("utf-8"))
        if not isinstance(claims, dict):
            return None, "the IdP token's claims are not an object", kid, 0, 0
        if claims.get("iss") != issuer:
            return None, "the IdP token names another issuer", kid, 0, 0
        aud = [claims["aud"]] if _is_str(claims.get("aud")) else claims.get("aud")
        if not isinstance(aud, list) or client not in aud:
            return None, "the IdP token's audience is not the gateway's client", kid, 0, 0
        if len(aud) > 1 and claims.get("azp") != client:
            return None, "the IdP token has several audiences, and its azp is not the gateway's client", kid, 0, 0
        if not (_is_str(claims.get("sub")) and claims["sub"]):
            return None, "the IdP token has no subject", kid, 0, 0
        iat, exp = claims.get("iat"), claims.get("exp")
        if not all(isinstance(t, (int, float)) and not isinstance(t, bool) for t in (iat, exp)) or not (iat >= 0 and exp > iat and exp <= LAST_TIME):
            return None, "the IdP token has no valid iat and exp", kid, 0, 0
        return claims, "", kid, float(iat - IDP_CLOCK_SKEW_SECONDS), float(exp)
    except Exception:
        return None, "the IdP token is malformed", None, 0, 0


def _approver_is_caller(record: dict, claims: dict, p: dict) -> bool:
    """The approver is never the caller: neither whom the gateway asked nor the token's subject is the principal or the
    agent. An access token's oauth: names count as the subject and the client they carry. Mirrors approverIsCaller."""
    ids = [str(p["principal"].get("id") or ""), str(p["agent"]["id"])]
    names = {n.lower() for x in ids for n in ((x, x[len("oauth:"):]) if x.startswith("oauth:") else (x,))}
    return any(_is_str(x) and x.lower() in names for x in (record.get("approver"), claims.get("sub")))


def _other_subject(record: dict, claims: dict) -> bool:
    return "subject" in record and claims.get("sub") != record["subject"]


def _idp_binds(a: dict, claims: dict, p: dict) -> tuple[str, bool, str]:
    """The record names the action of this call, as approvalActionDigest computes it, and the token carries it, or under binding_message names no other."""
    check = "approval payload binding"
    args, fields = p["request"]["args"], a.get("fields", {})
    action = None
    principal, agent, tool = p["principal"].get("id"), p["agent"]["id"], p["tool"]["name"]
    if all(_is_str(x) and x for x in (principal, agent, tool)) and isinstance(args, dict):
        action = {"type": IDP_ACTION_TYPE, "principal": principal, "agent": agent, "tool": tool, "argsDigest": digest(args)}
        for name in ACTION_FIELDS:
            source = fields.get(name, name)
            if source not in args:
                continue
            value = args[source]
            if name == "amount" and (isinstance(value, bool) or not isinstance(value, int) or abs(value) > MAX_SAFE_INTEGER):
                action = None
                break
            if name != "amount" and not (_is_str(value) and value):
                action = None
                break
            action[name] = value
    if action is None or digest(action) != a["idp"]["actionDigest"]:
        return check, False, "the IdP approval is for another action"
    if "authorization_details" not in claims:
        if a["idp"]["binding"] == "authorization_details":
            return check, False, "the IdP's token does not carry the action digest that the gateway asked about in authorization_details"
        return f"{check} not checked", True, "under binding_message the IdP's token does not carry the action digest, so it cannot prove what was approved"
    details = claims["authorization_details"]
    carried = isinstance(details, list) and any(isinstance(d, dict) and d.get("actionDigest") == a["idp"]["actionDigest"] for d in details)
    return check, carried, "the IdP's token carries the action digest" if carried else "the IdP's token names another action"


def _idp_approval_checks(p: dict, trust: Trust, add, args_withheld: bool) -> None:
    a = p["approval"]
    record = a["idp"]
    consumed = parse_instant(a.get("consumedAt"))
    checked = parse_instant(a["checkedAt"])
    if a["status"] == "approved":
        claims, fault, kid, issued, expires = _idp_token(record, trust.idp)
        caller = claims is not None and _approver_is_caller(record, claims, p)
        other = claims is not None and _other_subject(record, claims)
        detail = fault or ("the approver is the caller" if caller else "the IdP's token names another subject than the rule's" if other else f"attested by the IdP's key {kid or ''} at {record['issuer']}, not by the approver's own key; {claims['sub']} approved")
        add("approval signature (IdP key)", claims is not None and not caller and not other, detail)
        if claims is not None:
            times = [t for t in (checked, consumed) if t is not None]
            add("approval valid at forward time", all(issued <= t < expires for t in times))
            if args_withheld:
                add("approval payload binding", False, "the arguments are withheld, so the action digest cannot be recomputed")
            else:
                add(*_idp_binds(a, claims, p))
    consistent = (
        a["status"] == "approved"
        and consumed is not None
        and checked is not None
        and checked <= consumed
        and parse_instant(p.get("timestamp")) is not None
        and parse_instant(p["timestamp"]) <= checked
        and a["approverKeyids"] == []
        and _is_str(record.get("token"))
    )
    add("approval consistent with execution", consistent)


def _digest_checks(statement: dict, paths: list, add) -> None:
    p = statement["predicate"]
    subject = statement["subject"][0]["digest"]["sha256"]
    used: set = set()

    def committed_part(part: tuple[str, ...]) -> Optional[bool]:
        named = [path for path in paths if _under(path, part)]
        used.update(tuple(path) for path in named)
        if not named:
            return None
        return all(is_commitment(_at(p, path)) for path in named)

    request = p["request"]
    match = request["argsDigest"] == subject
    committed = committed_part(("request", "args"))
    if committed is None:
        ok = match and digest(request["args"]) == request["argsDigest"]
        add("request args digest", ok, "" if ok else "args, argsDigest, and the subject disagree")
    else:
        add("request args digest", committed and match, "committed, not recomputed" if committed else "a named path holds no commitment")

    execution = p["execution"]
    if execution["status"] in ("executed", "failed"):
        committed = committed_part(("execution", "result"))
        if committed is None:
            add("execution result digest", digest(execution["result"]) == execution["resultDigest"])
        else:
            add("execution result digest", committed, "committed, not recomputed" if committed else "a named path holds no commitment")

    facts = p.get("facts") if isinstance(p.get("facts"), dict) else {}
    for name in facts:
        for part in ("value", "args"):
            committed = committed_part(("facts", name, part))
            if committed is not None:
                add(f"fact {name} {part}", committed, "committed, not recomputed" if committed else "a named path holds no commitment")

    for path in paths:
        if tuple(path) in used:
            continue
        add(f"withheld {'.'.join(path)}", is_commitment(_at(p, path)))


def _result_withheld(paths: list) -> bool:
    return any(_under(path, ("execution", "result")) and not _under(path, ("execution", "result", "_meta")) for path in paths)


_PROVIDERS = {"stripe-webhook": ("stripe", "Stripe"), "github-delivery": ("github", "GitHub")}


def _is_provider_attestation(v: Any) -> bool:
    # Only a recognised, well-formed delivery takes the provider branch, so unknown or malformed evidence cannot
    # suppress the upstream-key check.
    return isinstance(v, dict) and v.get("provider") in _PROVIDERS and all(_is_str(v.get(f)) or is_commitment(v.get(f)) for f in ("rawBody", "signature", "bind"))


def _findings_keys(name: str, trust: Trust) -> list:
    return trust.findings if name in ("argsFindings", "resultFindings") and trust.findings else trust.upstream


def _fact_attestation_checks(p: dict, paths: list, trust: Trust, add) -> None:
    # A fact its source signed (the door's partner verdict), marked attested by the issuer: checked again under the
    # key the reader trusts for that source. The signature binds this receipt and tool, so a moved verdict fails.
    for name, fact in p["facts"].items():
        if not isinstance(fact, dict) or fact.get("provenance") != "attested":
            continue
        label = f"fact {name} signature (upstream key)"
        env = fact.get("attestation")
        keys = _findings_keys(name, trust)
        if any(_under(path, ("facts", name, "value")) for path in paths):
            add(f"fact {name} signature not checked", True, "the value is withheld")
        elif ["facts", name, "attestation"] in paths:
            add(label, False, "the value is in clear but its signature is withheld")
        elif not _is_envelope(env):
            add(label, False, "the fact is marked attested and carries no signature, and the capture note does not say it is withheld")
        elif not keys:
            add(label, False, "the fact is marked attested; give the signer's public key to check it")
        else:
            payload = dsse_payload(env)
            ok = (
                env["payloadType"] == UPSTREAM
                and bool(dsse_first_signer(env, keys))
                and isinstance(payload, dict)
                and payload.get("receiptId") == p["receiptId"]
                and payload.get("tool") == p["tool"]["name"]
                and payload.get("contentDigest") == digest(fact.get("value"))
            )
            add(label, ok)


def _result_fact_checks(p: dict, trust: Trust, add) -> None:
    # A fact on the result its source signed (a content engine's verdict): checked like a fact on the call, under the key
    # the reader trusts for that source, and not at all while the facts are withheld.
    decided = p.get("resultPolicy")
    facts = decided.get("facts") if isinstance(decided, dict) else None
    if not isinstance(facts, dict) or is_commitment(facts):
        return
    for name, fact in facts.items():
        if not isinstance(fact, dict) or fact.get("provenance") != "attested":
            continue
        label = f"result fact {name} signature (upstream key)"
        env = fact.get("attestation")
        keys = _findings_keys(name, trust)
        if not _is_envelope(env):
            add(label, False, "the fact is marked attested and carries no signature")
        elif not keys:
            add(label, False, "the fact is marked attested; give the signer's public key to check it")
        else:
            payload = dsse_payload(env)
            ok = (
                env["payloadType"] == UPSTREAM
                and bool(dsse_first_signer(env, keys))
                and isinstance(payload, dict)
                and payload.get("receiptId") == p["receiptId"]
                and payload.get("tool") == p["tool"]["name"]
                and payload.get("contentDigest") == digest(fact.get("value"))
            )
            add(label, ok)


def _policy_attestation_check(p: dict, paths: list, trust: Trust, add) -> None:
    # A decision its service signed (an AuthZEN answer), marked attested by the issuer: the signature binds this receipt
    # and tool to the digest of the request and to the answer, the request is the one rebuilt from the call the receipt
    # records, and the answer's decision must be the receipt's.
    policy = p.get("policy")
    if not isinstance(policy, dict) or policy.get("provenance") != "attested":
        return
    label = "policy signature (policy key)"
    evidence = policy.get("authzen")
    env = evidence.get("attestation") if isinstance(evidence, dict) else None
    answer = evidence.get("answer") if isinstance(evidence, dict) else None

    def hidden(prefix: tuple) -> bool:
        return any(_under(path, prefix) or _under(list(prefix), tuple(path)) for path in paths)

    if hidden(("policy", "authzen")):
        add("policy signature not checked", True, "the service's answer is withheld")
    elif not (_is_envelope(env) and isinstance(answer, dict) and isinstance(evidence.get("requestDigest"), str)):
        add(label, False, "the decision is marked attested and carries no signed answer, and the capture note does not say it is withheld")
    elif hidden(("request", "args")) or hidden(("delegation",)) or any(hidden(("facts", name, "value")) for name in p["facts"]):
        add("policy signature not checked", True, "the call's arguments, facts, or grant are withheld")
    elif not trust.policy:
        add(label, False, "the decision is marked attested; give the service's public key to check it")
    else:
        payload = dsse_payload(env)
        decision = answer.get("decision")
        ok = (
            env["payloadType"] == UPSTREAM
            and bool(dsse_first_signer(env, trust.policy))
            and isinstance(payload, dict)
            and payload.get("receiptId") == p["receiptId"]
            and payload.get("tool") == p["tool"]["name"]
            and payload.get("contentDigest") == digest({"request": evidence["requestDigest"], "answer": answer})
            and _authzen_asked_about(p, evidence["requestDigest"])
            and isinstance(decision, bool)
            and decision == (policy.get("decision") == "allow")
        )
        add(label, ok)


def _authzen_asked_about(p: dict, request_digest: str) -> bool:
    """True when request_digest is that of a request the gateway sends for this call (authzenRequest in
    src/authzen.ts): one per agent of the delegation chain, or one for an access token's client, the last agent's
    recorded for an allow and a refusing agent's for a deny. Mirrors askedAbout in src/verify.ts."""
    args = p["request"].get("args") if isinstance(p.get("request"), dict) else None
    if not isinstance(args, dict):
        return False
    if "token" in p and not p.get("delegation"):
        token = p["token"]
        if not _is_token_record(token):
            return False
        chain: list = ["oauth:" + token["clientId"]]
        authority: dict = {"token": {"issuer": token["issuer"], "subject": token["subject"], "clientId": token["clientId"], "scopes": token["scopes"]}}
        principal: Any = "oauth:" + token["subject"]
    else:
        delegation = p.get("delegation")
        env = delegation.get("envelope") if isinstance(delegation, dict) else None
        grant = dsse_payload(env) if _is_envelope(env) and env["payloadType"] == DELEGATION else None
        if not isinstance(grant, dict) or _delegation_payload_fault(grant):
            return False
        chain = []
        link: Any = grant
        while isinstance(link, dict) and not _delegation_payload_fault(link) and len(chain) <= MAX_CHAIN_DEPTH:
            chain.insert(0, link["agent"])
            parent = link.get("parent")
            link = dsse_payload(parent) if _is_envelope(parent) else None
        authority = {"grant": {"principal": grant["principal"], "scopes": grant["scopes"], "chain": chain}}
        principal = grant["principal"]
    facts = {name: fact["value"] for name, fact in p["facts"].items() if isinstance(fact, dict) and "value" in fact}
    context = {"args": args, "facts": facts, **authority}
    if isinstance(p.get("rate"), dict):
        context["rate"] = {key: p["rate"][key] for key in ("agent", "tool") if key in p["rate"]}
    tool = p["tool"]["name"]
    agents = chain[-1:] if p["policy"].get("decision") == "allow" else chain
    return any(
        digest({"subject": {"type": "agent", "id": agent, "properties": {"principal": principal}}, "action": {"name": tool}, "resource": {"type": "tool", "id": tool}, "context": context}) == request_digest
        for agent in agents
    )


def _upstream_checks(p: dict, paths: list, trust: Trust, add) -> None:
    execution = p["execution"]
    if execution["status"] not in ("executed", "failed") or "upstream" not in execution:
        return
    upstream = execution["upstream"]
    result = execution["result"]
    if _is_provider_attestation(upstream):
        if not trust.provider_secrets:
            return
        if _result_withheld(paths) or any(_under(path, ("execution", "upstream")) for path in paths):
            add("upstream signature not checked", True, "the result or the delivery is withheld")
            return
        name, label = _PROVIDERS[upstream["provider"]]
        secret = trust.provider_secrets.get(name)
        if secret is None:
            add("upstream signature (provider secret)", False, f"no {label} secret given")
            return
        ok, detail = _provider_delivery(upstream, result, secret, parse_instant(p.get("timestamp")))
        add("upstream signature (provider secret)", ok, detail)
        return
    if not trust.upstream:
        return
    if _result_withheld(paths):
        add("upstream signature not checked", True, "the result is withheld")
        return
    if ["execution", "upstream", "envelope"] in paths:
        add("upstream signature (upstream key)", False, "the result is in clear but the upstream's signature is withheld")
        return
    env = upstream.get("envelope") if isinstance(upstream, dict) else None
    if not _is_envelope(env):
        add("upstream signature (upstream key)", False, "the receipt carries no upstream envelope, and the capture note does not say it is withheld")
        return
    payload = dsse_payload(env)
    content = {"content": result.get("content"), "isError": result.get("isError", False)} if isinstance(result, dict) else None
    ok = (
        env["payloadType"] == UPSTREAM
        and bool(dsse_first_signer(env, trust.upstream))
        and isinstance(payload, dict)
        and payload.get("receiptId") == p["receiptId"]
        and payload.get("tool") == p["tool"]["name"]
        and payload.get("contentDigest") == digest(content)
    )
    # the attestation covers content and isError only
    unsigned = ok and isinstance(result, dict) and "structuredContent" in result
    add("upstream signature (upstream key)", ok, "it does not cover structuredContent" if unsigned else "")


_WORD = set("0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_")


def _path_value(value: Any, path: Iterable[str]) -> Any:
    """The value at a dot path: through keys of objects, and items of lists by index."""
    for segment in path:
        if isinstance(value, dict) and segment in value:
            value = value[segment]
        elif isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]{0,8}", segment) and int(segment) < len(value):
            value = value[int(segment)]
        else:
            return _MISSING
    return value


def _identifier_text(value: Any) -> Optional[str]:
    """The text of a value that a delivery can bind on: a string, or the digits of a safe integer. A boolean, an
    object, or a list has none."""
    if isinstance(value, float) and value.is_integer():
        value = int(value)
    if isinstance(value, bool) or not isinstance(value, (str, int)) or (isinstance(value, int) and abs(value) >= 2**53):
        return None
    return str(value)


def _received_values(result: Any) -> list:
    """Every string and number in what the agent received: values only, never a key, and never _meta, which
    carries the delivery itself."""
    out: list = []
    stack = [result.get(k) for k in ("content", "isError", "structuredContent")] if isinstance(result, dict) else []
    while stack:
        v = stack.pop()
        # NaN and Infinity are not JSON, and canonical_json refuses them
        if isinstance(v, str) or (isinstance(v, (int, float)) and not isinstance(v, bool) and v == v and v not in (float("inf"), float("-inf"))):
            out.append(v)
        elif isinstance(v, dict):
            stack.extend(v.values())
        elif isinstance(v, list):
            stack.extend(v)
    return out


def _has_word(text: str, word: str) -> bool:
    """True when the text holds the identifier as a whole word, so that a longer identifier does not match."""
    i = text.find(word)
    while i >= 0:
        end = i + len(word)
        if text[max(i - 1, 0) : i] not in _WORD and text[end : end + 1] not in _WORD:
            return True
        i = text.find(word, i + 1)
    return False


def _provider_delivery(upstream: dict, result: Any, secret: str, receipt_time: Optional[float]) -> tuple[bool, str]:
    raw, signature, bind = upstream.get("rawBody"), upstream.get("signature"), upstream.get("bind")
    if not (_is_str(raw) and _is_str(signature) and _is_str(bind)):
        return False, "delivery has no raw body, signature, and binding"
    key = _utf8(secret)
    if upstream["provider"] == "stripe-webhook":
        # one timestamp, and one v1 signature for each secret in use while a secret rolls
        parts = [item.split("=", 1) for item in signature.split(",") if "=" in item]
        stamps = [v for k, v in parts if k == "t"]
        if len(stamps) != 1 or not re.fullmatch(r"[0-9]{1,15}", stamps[0]):
            return False, "Stripe signature has no timestamp"
        expected = _utf8(hmac.new(key, _utf8(stamps[0] + "." + raw), hashlib.sha256).hexdigest())
        # bytes, because compare_digest refuses a string that is not ASCII
        if not any(k == "v1" and hmac.compare_digest(_utf8(v), expected) for k, v in parts):
            return False, "HMAC does not verify"
        if receipt_time is None or abs(int(stamps[0]) - receipt_time) > STRIPE_TOLERANCE_SECONDS:
            return False, "Stripe timestamp outside tolerance of the receipt's"
    elif upstream["provider"] == "github-delivery":
        expected = _utf8("sha256=" + hmac.new(key, _utf8(raw), hashlib.sha256).hexdigest())
        if not hmac.compare_digest(_utf8(signature), expected):
            return False, "HMAC does not verify"
    else:
        return False, f"unknown provider {upstream['provider']}"
    try:
        bound = _path_value(parse_json(raw), bind.split("."))
    except (ValueError, RecursionError):
        return False, "raw body is not JSON"
    if bound is _MISSING or bound is None or bound == "":
        return False, f"{bind} is not a value in the delivery"
    identifier = _identifier_text(bound)
    if identifier is None:
        return False, f"{bind} is not a string or an integer"
    if not any(_has_word(v, identifier) if isinstance(v, str) else canonical_json(v) == identifier for v in _received_values(result)):
        return False, f"{bind} does not appear in the result"
    return True, f"attested (shared secret), bound {bind}"


def _authorization_checks(statement: dict, bundle: dict, trust: Trust, add, forwarded: bool, log: Optional[list], log_id: Optional[str]) -> None:
    p = statement["predicate"]
    a = p["authorization"]
    env = a["envelope"]
    signers = dsse_first_signer(env, trust.issuer)
    signed = bool(signers) and p["issuer"]["keyid"] in signers
    add("authorization signature (issuer key)", signed)
    auth = dsse_payload(env)
    q = auth.get("predicate") if isinstance(auth, dict) else None
    names = (
        env["payloadType"] == IN_TOTO
        and auth.get("_type") == STATEMENT_TYPE
        and auth.get("predicateType") == AUTHORIZATION_PREDICATE
        and isinstance(q, dict)
        and auth.get("subject") == statement["subject"]
        and q.get("receiptId") == p["receiptId"]
        and _at(q, ("tool", "name")) == p["tool"]["name"]
        and _at(q, ("request", "argsDigest")) == p["request"]["argsDigest"]
        and _at(q, ("agent", "id")) == p["agent"]["id"]
        and _at(q, ("principal", "id")) == p["principal"].get("id")
        # an observe-mode deny is forwarded, so it is precommitted too
        and (_at(q, ("policy", "decision")) == "allow" or (_at(q, ("policy", "decision")) == "deny" and _at(q, ("policy", "enforced")) is False))
    )
    add("authorization names this call", names)
    if not isinstance(q, dict):
        q = {}

    if "build" in p or "build" in q:
        pre, final = q.get("build"), p.get("build")
        add("authorization names this build", isinstance(pre, dict) and isinstance(final, dict) and pre.get("digest") == final.get("digest") and (not forwarded or pre.get("status") == "tested"))
    if "approval" in p or "approval" in q:
        pre, final = q.get("approval"), p.get("approval")
        carries = isinstance(pre, dict) and isinstance(final, dict) and all(pre.get(k, _MISSING) == final.get(k, _MISSING) for k in ("envelope", "idp", "channel", "requiredApprovers", "fields"))
        add("authorization carries this approval", carries, "" if carries else "the approval in the precommit and in the receipt differ, or only one of them has one")
        if forwarded:
            paths = _note_paths(q)[0] or []
            withheld = ["approval", "envelope"] in paths
            args_withheld = any(_under(path, ("request", "args")) for path in paths)
            add("authorization approval was valid", _precommit_approval_valid(pre, final, parse_instant(p.get("timestamp")), trust, withheld, args_withheld, p))

    if "operation" in p or "operation" in q:
        add("authorization names this operation", _same_operation(p.get("operation"), q.get("operation"), submitted=True))

    head = _tree_head(a["treeHead"], trust, Report(), "")
    add("authorization tree head signature", head is not None)
    if head is None:
        return
    if log_id is not None:
        add("authorization tree head names the expected log", head.get("log") == log_id, str(head.get("log")))
    inclusion = a["inclusion"]
    included = inclusion["treeSize"] == head["treeSize"] and _inclusion(_utf8(canonical_json(env)), inclusion, head)
    add("authorization log inclusion proof", included)
    receipt = bundle["inclusion"]
    before = inclusion["leafIndex"] < receipt["leafIndex"] and inclusion["treeSize"] <= receipt["treeSize"]
    add("authorization logged before execution", before, f"leaf {inclusion['leafIndex']} before leaf {receipt['leafIndex']}")
    if log is not None:
        add("authorization log file root matches tree head", _in_log_copy(log, head), f"at tree size {head['treeSize']}")


def _precommit_approval_valid(pre: Any, final: Any, receipt_time: Optional[float], trust: Trust, envelope_withheld: bool, args_withheld: bool, p: dict) -> bool:
    if _approval_record_fault(pre) or pre["status"] != "approved" or not isinstance(final, dict) or parse_instant(final.get("checkedAt")) is None:
        return False
    if "channel" in pre:
        checked = parse_instant(pre["checkedAt"])
        return (
            _channel_in_window(pre["channel"], [checked])
            and receipt_time is not None
            and receipt_time <= checked <= parse_instant(final["checkedAt"])
            and pre["approverKeyids"] == []
            and len(pre["channel"]["answeredBy"]) >= pre["requiredApprovers"]
        )
    if "idp" in pre:
        checked = parse_instant(pre["checkedAt"])
        claims, _, _, issued, expires = _idp_token(pre["idp"], trust.idp)
        return (
            claims is not None
            and not _approver_is_caller(pre["idp"], claims, p)
            and not _other_subject(pre["idp"], claims)
            and issued <= checked < expires
            and receipt_time is not None
            and receipt_time <= checked <= parse_instant(final["checkedAt"])
            and pre["approverKeyids"] == []
        )
    ids = pre["approverKeyids"]
    if len(set(ids)) != len(ids) or len(ids) < pre["requiredApprovers"]:
        return False
    checked = parse_instant(pre["checkedAt"])
    if receipt_time is None or not receipt_time <= checked <= parse_instant(final["checkedAt"]):
        return False
    env = pre.get("envelope")
    # a declared envelope counts as withheld only while a commitment stands there; one in clear is checked
    if envelope_withheld and is_commitment(env):
        return args_withheld
    payload = dsse_payload(env) if _is_envelope(env) and env["payloadType"] == APPROVAL else None
    if payload is None or _approval_payload_fault(payload):
        return False
    trusted = set(dsse_signers(env, trust.approval))
    return set(ids) <= trusted and _within(checked, payload)


OPERATION_STATUSES = ("submitted", "pending", "confirmed", "failed", "unknown")
OPEN_STATUSES = ("submitted", "pending", "unknown")
BUDGET_PERIOD = re.compile(r"^\d{4}-\d{2}-\d{2}$")
CURRENCY = re.compile(r"^[A-Z]{3}$")


def _operation_fault(op: Any) -> str:
    if not isinstance(op, dict):
        return "operation is not an object"
    if "id" in op and not (_is_str(op["id"]) and UUID.match(op["id"])):
        return "operation id is not a UUID"
    if not (_is_str(op.get("originalReceiptId")) and UUID.match(op["originalReceiptId"])):
        return "operation originalReceiptId is not a UUID"
    if not all(_is_str(op.get(k)) and HEX64.fullmatch(op[k]) for k in ("idempotencyKey", "lookupDigest")):
        return "operation idempotencyKey or lookupDigest is not a sha256"
    if op.get("status") not in OPERATION_STATUSES or op.get("provenance") != "observed":
        return "operation status or provenance is invalid"
    budget = op.get("budget")
    if not (
        isinstance(budget, dict)
        and _is_str(budget.get("id"))
        and 0 < len(budget["id"]) <= 128
        and _is_str(budget.get("currency"))
        and CURRENCY.match(budget["currency"])
        and _is_str(budget.get("period"))
        and BUDGET_PERIOD.match(budget["period"])
    ):
        return "operation budget is invalid"
    return ""


def _same_operation(op: Any, first: Any, *, submitted: bool = False) -> bool:
    """The same logical operation; an id withheld on either side is not compared."""
    if not isinstance(op, dict) or _operation_fault(first):
        return False
    if submitted and first["status"] != "submitted":
        return False
    same_id = "id" not in op or "id" not in first or op["id"] == first["id"]
    return same_id and all(op.get(k, _MISSING) == first.get(k, _MISSING) for k in ("idempotencyKey", "lookupDigest", "originalReceiptId")) and canonical_json(op.get("budget")) == canonical_json(first.get("budget"))


def _operation_checks(p: dict, kind: Any, status: str, reconciliation: bool, add) -> None:
    op = p["operation"]
    add("operation observed by gateway", kind == "gateway" and op["provenance"] == "observed")
    if reconciliation:
        return
    retry = op["originalReceiptId"] != p["receiptId"]
    add("operation names this original receipt", not retry or status == "withheld", "a retry is withheld and names the first receipt" if retry else "")
    refused = status in ("withheld", "denied")
    awaits = retry or op["status"] in OPEN_STATUSES or (refused and op["status"] == "failed")
    add("operation awaits provider reconciliation", awaits, "" if awaits else f"a {op['status']} outcome needs a provider reconciliation receipt")
    add("operation carries committed authorization", refused or "authorization" in p, "" if refused or "authorization" in p else f"a {status} financial call with no authorization committed first")


def _reconciliation_checks(p: dict, bundle: dict, trust: Trust, report: Report, add, prefix: str, log: Optional[list], log_id: Optional[str], require_strict: bool) -> None:
    r = p["reconciliation"]
    original = r["original"]
    signers = dsse_first_signer(original.get("envelope"), trust.issuer)
    original_statement = dsse_payload(original.get("envelope")) if signers else None
    q = original_statement.get("predicate") if isinstance(original_statement, dict) else None
    eligible = isinstance(q, dict) and "reconciliation" not in q
    original_ok = False
    if eligible:
        sub = Report()
        if original_statement.get("predicateType") == RECEIPT_PREDICATE:
            # the original is held to what the reader asks of the receipt: the log, its id, and strict mode
            _verify(original, trust, sub, log=log, log_id=log_id, require_strict=require_strict, prefix="", nested=True)
        else:
            _verify_authorization_bundle(original, trust, sub, log, log_id, require_strict)
        original_ok = sub.ok
        for c in sub.checks:
            report.add(prefix + "reconciliation original " + c.name, c.ok, c.detail)
    add("reconciliation original evidence verifies", eligible and original_ok)
    q = q if isinstance(q, dict) else {}
    op, first = p.get("operation"), q.get("operation")
    first_t, t = parse_instant(q.get("timestamp")), parse_instant(p.get("timestamp"))
    links = (
        isinstance(first, dict)
        and not _operation_fault(first)
        and first["status"] in OPEN_STATUSES
        and first["originalReceiptId"] == q.get("receiptId")
        and isinstance(op, dict)
        and op.get("originalReceiptId") == q.get("receiptId")
        and p["receiptId"] != q.get("receiptId")
        and _same_operation(op, first)
        and all(canonical_json(p.get(k)) == canonical_json(q.get(k)) for k in ("principal", "agent", "tool", "delegation", "token"))
        and p["issuer"]["keyid"] == _at(q, ("issuer", "keyid"))
        and first_t is not None
        and t is not None
        and t >= first_t
    )
    add("reconciliation links the original operation", links)
    lookup = r["lookup"]
    add("reconciliation lookup matches authorization", isinstance(first, dict) and digest(lookup) == first.get("lookupDigest"))
    paths = _note_paths(p)[0] or []
    if any(_under(path, ("request", "args")) for path in paths):
        add("reconciliation lookup args match request", True, "request arguments committed under the capture rule")
    else:
        add("reconciliation lookup args match request", canonical_json(lookup.get("args")) == canonical_json(p["request"]["args"]))
    included = original.get("inclusion")
    before = _is_inclusion(included) and included["leafIndex"] < bundle["inclusion"]["leafIndex"] and included["treeSize"] <= bundle["inclusion"]["treeSize"]
    heads = [dsse_payload(h) if dsse_first_signer(h, trust.log or trust.issuer) else None for h in (original.get("treeHead"), bundle["treeHead"])]
    same_log = all(isinstance(h, dict) for h in heads) and heads[0].get("log") == heads[1].get("log")
    add("reconciliation logged after original", before and same_log)
    terminal = isinstance(op, dict) and op.get("status") in ("confirmed", "failed")
    add("reconciliation records a terminal provider outcome", terminal and p["execution"]["status"] == "executed" and p["execution"].get("provenance") == "observed")
    if _result_withheld(paths):
        add("reconciliation provider status", True, "provider result withheld; disclose it to recompute the observed status")
    else:
        add("reconciliation provider status", *_provider_status(p, lookup, terminal))


def _provider_value(result: Any, path: Any) -> Any:
    content = result.get("content") if isinstance(result, dict) else None
    text = next((c for c in content if isinstance(c, dict) and c.get("type") == "text"), None) if isinstance(content, list) else None
    if not (isinstance(text, dict) and _is_str(text.get("text")) and _is_str(path)):
        return _MISSING
    try:
        record = parse_json(text["text"])
    except ValueError:
        return _MISSING
    return _at(record, path.split("."))


def _provider_status(p: dict, lookup: dict, terminal: bool) -> tuple[bool, str]:
    op = p.get("operation") or {}
    result = p["execution"].get("result")
    state = _provider_value(result, lookup.get("statusPath"))
    confirmed, failed = lookup.get("confirmed"), lookup.get("failed")
    mapped = None
    if _is_str(state):
        mapped = "confirmed" if isinstance(confirmed, list) and state in confirmed else "failed" if isinstance(failed, list) and state in failed else None
    identity = _provider_value(result, lookup.get("identityPath"))
    errored = isinstance(result, dict) and result.get("isError") is True
    ok = terminal and mapped == op.get("status") and identity == op.get("idempotencyKey") and not errored
    return ok, f"provider state {state if state is not _MISSING else 'missing'} maps to {mapped}; the gateway observed the read, no provider signature is implied"


def _verify_authorization_bundle(bundle: dict, trust: Trust, report: Report, log: Optional[list], log_id: Optional[str], require_strict: bool) -> None:
    env = bundle.get("envelope")
    signers = dsse_first_signer(env, trust.issuer)
    st = dsse_payload(env) if signers else None
    typed = isinstance(st, dict) and env["payloadType"] == IN_TOTO and st.get("predicateType") == AUTHORIZATION_PREDICATE
    if not report.add("authorization signature (issuer key)", typed):
        return
    p = st.get("predicate")
    shaped = dict(st, predicate=dict(p, session={"id": None, "toolUseId": None, "provenance": "claimed"}, model={"id": None, "provenance": "claimed"}, execution={"status": "withheld", "provenance": "observed"})) if isinstance(p, dict) else st
    fault = _structural(shaped)
    if not (isinstance(bundle.get("treeHead"), dict) and _is_inclusion(bundle.get("inclusion"))):
        fault = fault or "the authorization has no tree head and inclusion proof"
    if not report.add("structural parts in clear", not fault, fault):
        return
    kind = p["issuer"].get("kind")
    report.add("authorization issued by the gateway", kind in ("gateway", "door") and p["issuer"]["keyid"] in signers)
    report.add("authorization operation is submitted", kind == "door" or _at(p, ("operation", "status")) == "submitted", "a door has no operations" if kind == "door" else "")
    policy = p.get("policy")
    permits = isinstance(policy, dict) and (
        (policy["decision"] == "allow" and isinstance(policy.get("errors"), list) and not policy["errors"])
        or (policy["decision"] == "deny" and policy.get("enforced") is False)
    )
    report.add("authorization permits the original call", permits)
    # the original is held to what the reader asks of the receipt, as an original receipt is
    if require_strict:
        _strict_checks(p["issuer"], bundle["treeHead"], trust, report.add)
    if "token" in p:
        report.add("access token binds principal and agent", _token_binds(p))
        report.add("access token valid at receipt time", _token_valid_at(p["token"], parse_instant(p.get("timestamp"))))
        report.add("executed tool within token scope", _token_scope(p["token"], p["tool"]["name"]) in p["token"]["scopes"])
    else:
        links, fault, root_signers = _delegation_chain(_at(p, ("delegation", "envelope")), trust.principal) if "delegation" in p else (None, "no delegation", [])
        report.add("delegation signature (principal key)", links is not None, fault)
        if links is not None:
            leaf = links[0]
            principal = p["principal"]
            report.add("delegation binds principal and agent", principal["provenance"] == "attested" and leaf["principal"] == principal["id"] and leaf["agent"] == p["agent"]["id"] and principal["keyid"] in root_signers)
            t = parse_instant(p.get("timestamp"))
            report.add("delegation valid at receipt time", t is not None and max(parse_instant(x["issuedAt"]) for x in links) <= t < min(parse_instant(x["expiresAt"]) for x in links))
            report.add("executed tool within delegated scope", p["tool"]["name"] in leaf["scopes"])
        _build_checks(p, trust, report.add, True)
    paths = _note_paths(p)[0] or []
    report.add("captured commitments are well formed", all(is_commitment(_at(p, path)) for path in paths))
    args_withheld = any(_under(path, ("request", "args")) for path in paths)
    report.add("request args digest", st["subject"][0]["digest"]["sha256"] == p["request"]["argsDigest"] and (args_withheld or digest(p["request"]["args"]) == p["request"]["argsDigest"]))
    # the call was forwarded, or may have been: the precommit's approval must be valid and bind this authorization's own call
    if "approval" in p:
        pre = p["approval"]
        envelope_withheld = ["approval", "envelope"] in paths and is_commitment(pre.get("envelope"))
        report.add("authorization approval was valid", _precommit_approval_valid(pre, pre, parse_instant(p.get("timestamp")), trust, envelope_withheld, args_withheld, p))
        if "channel" in pre and not _approval_record_fault(pre):
            report.add("approval payload binding not checked", True, CHANNEL_BINDING_DETAIL)
        claims = _idp_token(pre["idp"], trust.idp)[0] if "idp" in pre and not _approval_record_fault(pre) else None
        if claims is not None:
            name, ok, _ = ("approval payload binding", False, "") if args_withheld else _idp_binds(pre, claims, p)
            report.add(name, ok)
        payload = None if envelope_withheld or _approval_record_fault(pre) else _signed_approval(pre, trust)
        if payload is not None:
            # with the arguments withheld, the principal, agent, tool, and check time still bind; the arguments stay committed
            report.add("approval payload binding", _approval_binds(payload, p, pre.get("fields", {}), args_withheld) and _within(parse_instant(pre["checkedAt"]), payload))
    _fact_attestation_checks(p, paths, trust, report.add)
    _policy_attestation_check(p, paths, trust, report.add)
    head = _tree_head(bundle["treeHead"], trust, report)
    if head is not None:
        if log_id is not None:
            report.add("tree head names the expected log", head.get("log") == log_id)
        inclusion = bundle["inclusion"]
        report.add("log inclusion proof", inclusion["treeSize"] == head["treeSize"] and _inclusion(_utf8(canonical_json(env)), inclusion, head))
        if log is not None:
            report.add("log file root matches tree head", _in_log_copy(log, head))


# Auditing across receipts


def audit_extends(older: Any, newer: Any, proof: Any, keys: list[PublicKey], log_id: Optional[str] = None, witness_keys: Optional[list[PublicKey]] = None) -> Report:
    report = Report()
    trust = Trust(issuer=[], log=keys)
    old = _tree_head(older, trust, report, "older ")
    new = _tree_head(newer, trust, report, "newer ")
    if old is None or new is None:
        return report
    if log_id is not None:
        report.add("both tree heads name the expected log", old.get("log") == log_id and new.get("log") == log_id)
    elif old.get("log") != new.get("log"):
        report.add("both tree heads name the same log", False)
    if not report.add("older is not larger than newer", old["treeSize"] <= new["treeSize"], f"{old['treeSize']} <= {new['treeSize']}"):
        return report
    hashes = _hashes(proof)
    ok = hashes is not None and verify_consistency(old["treeSize"], new["treeSize"], bytes.fromhex(old["rootHash"]), bytes.fromhex(new["rootHash"]), hashes)
    report.add("newer log extends older log", ok)
    if witness_keys:
        report.add("newer tree head countersigned by a witness", bool(dsse_signers(newer, witness_keys)))
    return report


# Command line


def _keys(paths: Optional[list[str]]) -> list[PublicKey]:
    keys = []
    for path in paths or []:
        with open(path, encoding="utf-8") as f:
            keys.append(load_public_key(f.read()))
    return keys


def read_log(path: str) -> list:
    """A log file: one JSON value per line, the leaf as a string, {"hash"} in a hash-only log, or {"pruned"} after retention."""
    with open(path, encoding="utf-8") as f:
        return [parse_json(line) for line in f.read().splitlines() if line]


def main(argv: Optional[list[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="agent-custody-verify", description="Verify an agent-custody receipt bundle against the public keys you trust.")
    parser.add_argument("bundle", help="receipts/<receiptId>.json")
    parser.add_argument("--issuer-key", action="append", required=True, help="PEM public key of a trusted issuer; repeatable")
    parser.add_argument("--principal-key", action="append", help="PEM public key of a trusted principal; repeatable")
    parser.add_argument("--approval-key", action="append", help="PEM public key of a trusted human approver; repeatable")
    parser.add_argument("--idp-keys", action="append", default=[], help="JWKS file of the IdP that attests approvals (its jwks_uri document); repeatable; needs --idp-issuer")
    parser.add_argument("--idp-issuer", help="the issuer of the IdP whose keys --idp-keys gives; a token and a receipt must name it")
    parser.add_argument("--idp-client", help="the gateway's client id at the IdP, pinned; without it, the receipt's is used")
    parser.add_argument("--upstream-key", action="append", help="PEM public key of a trusted upstream; repeatable")
    parser.add_argument("--findings-key", action="append", help="PEM public key of a content engine that signs its findings; checks the facts argsFindings and resultFindings; repeatable")
    parser.add_argument("--evaluator-key", action="append", help="PEM public key of an evaluator that signs the test results of agent builds; repeatable")
    parser.add_argument("--policy-key", action="append", help="PEM public key of a trusted decision service (an AuthZEN service that signs its answers); repeatable")
    parser.add_argument("--log-key", action="append", help="PEM public key of a trusted remote log; repeatable")
    parser.add_argument("--provider-secret-env", action="append", default=[], metavar="PROVIDER=VAR", help="environment variable holding a provider's shared secret, e.g. stripe=STRIPE_WEBHOOK_SECRET")
    parser.add_argument("--log", help="a copy of the log, one leaf per line")
    parser.add_argument("--log-id", help="the log id the tree head must name")
    parser.add_argument("--require-strict", action="store_true", help="require a strict gateway, a tree head that a --log-key signed, and a precommit on every forwarded call")
    parser.add_argument("--json", action="store_true", help="print the report as JSON")
    args = parser.parse_args(argv)
    if bool(args.idp_keys) != bool(args.idp_issuer) or (args.idp_client and not args.idp_issuer):
        parser.error("--idp-keys needs --idp-issuer, the IdP the keys belong to, and --idp-issuer and --idp-client need --idp-keys")

    secrets = {}
    for item in args.provider_secret_env:
        provider, _, var = item.partition("=")
        if not var or var not in os.environ:
            parser.error(f"--provider-secret-env {item}: set the variable and pass PROVIDER=VAR")
        secrets[provider] = os.environ[var]
    trust = Trust(
        issuer=_keys(args.issuer_key),
        principal=_keys(args.principal_key),
        approval=_keys(args.approval_key),
        upstream=_keys(args.upstream_key),
        log=_keys(args.log_key),
        policy=_keys(args.policy_key),
        findings=_keys(args.findings_key),
        evaluator=_keys(args.evaluator_key),
        provider_secrets=secrets,
        idp={"issuer": args.idp_issuer, "keys": [k for path in args.idp_keys for k in _jwks(path)], **({"clientId": args.idp_client} if args.idp_client else {})} if args.idp_issuer else None,
    )
    with open(args.bundle, encoding="utf-8") as f:
        bundle = parse_json(f.read())
    report = verify_bundle(bundle, trust, log=read_log(args.log) if args.log else None, log_id=args.log_id, require_strict=args.require_strict)
    report.fields = _fields(bundle)
    if args.json:
        print(json.dumps(report.to_dict(), indent=2))
    else:
        for c in report.checks:
            print(_one_line(f"{'PASS' if c.ok else 'FAIL'}  {c.name}" + (f"  ({c.detail})" if c.detail else "")))
        for name, provenance, value in report.fields:
            print(_one_line(f"{name:<15} {provenance:<11} {value}"))
        print("VERIFIED" if report.ok else "NOT VERIFIED")
    return 0 if report.ok else 1


def _one_line(text: str) -> str:
    """The text with each control character, line break, and bidirectional control as an escape: a value from the bundle cannot start a line of the report."""
    return re.sub("[\\x00-\\x1f\\x7f-\\x9f\\u061c\\u200e\\u200f\\u2028-\\u202e\\u2066-\\u2069]", lambda m: f"\\u{ord(m[0]):04x}", text)


def _jwks(path: str) -> list:
    with open(path, encoding="utf-8") as f:
        try:
            doc = parse_json(f.read())
        except ValueError:
            raise SystemExit(f"{path} is not a JWKS: it is not JSON") from None
    keys = doc.get("keys") if isinstance(doc, dict) else None
    if not isinstance(keys, list):
        raise SystemExit(f"{path} is not a JWKS: it has no keys array")
    return keys


def _fields(bundle: Any) -> list[tuple[str, str, str]]:
    statement = dsse_payload(bundle.get("envelope")) if isinstance(bundle, dict) else None
    p = statement.get("predicate") if isinstance(statement, dict) else None
    if not isinstance(p, dict):
        return []
    rows = []
    for name in ("principal", "agent", "model", "tool"):
        part = p.get(name)
        if isinstance(part, dict):
            rows.append((name, str(part.get("provenance")), str(part.get("name", part.get("id")))))
    if isinstance(p.get("request"), dict):
        rows.append(("args", str(p["request"].get("provenance")), canonical_json(p["request"].get("args"))))
    for name, fact in (p.get("facts") or {}).items():
        if isinstance(fact, dict):
            rows.append((f"fact.{name}", str(fact.get("provenance")), canonical_json(fact.get("value"))))
    if isinstance(p.get("policy"), dict):
        rows.append(("policy", str(p["policy"].get("provenance")), str(p["policy"].get("decision"))))
    if isinstance(p.get("execution"), dict):
        rows.append(("execution", str(p["execution"].get("provenance")), str(p["execution"].get("status"))))
    if isinstance(p.get("resultPolicy"), dict):
        rows.append(("result policy", str(p["resultPolicy"].get("provenance")), f"{p['resultPolicy'].get('decision')} -> {p['resultPolicy'].get('outcome')}"))
        result_facts = p["resultPolicy"].get("facts")
        if is_commitment(result_facts):
            rows.append(("result facts", "-", "(withheld under the capture rule)"))
        elif isinstance(result_facts, dict):
            for name, fact in result_facts.items():
                if isinstance(fact, dict):
                    rows.append((f"result.{name}", str(fact.get("provenance")), canonical_json(fact.get("value"))))
    return rows


if __name__ == "__main__":
    sys.exit(main())
