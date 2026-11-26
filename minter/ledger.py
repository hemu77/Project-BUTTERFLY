"""Hash-chained, append-only dogfood log and single-use mint ledger (WP5, WP7).

Fails closed: any store or validation problem raises; verify() reports the first bad seq.
Tamper-evidence comes from the hash chain; tamper-resistance from S3 Object Lock on the store.
Known limit of any chain: removing the newest entries leaves a valid shorter chain. Mitigation (head
anchor): DogfoodLog.head() returns the newest entry hash; scripts/export_dogfood.py prints it, every
release commit message carries it as a `Dogfood-Head: <seq> <hash>` trailer and the write-up quotes the
latest one. Anything recorded outside the bucket (git history, the published write-up) is an
independent anchor: has_anchor(seq, hash) must hold for every anchor ever published, so truncating
below a published anchor is detected. Truncation of entries newer than the last anchor is not.
MintLedger.head() is a digest over every mint record, for the same purpose.

Entry outcomes: the authorize verdict (PASS, REFUSE, NEEDS-TWO, UNKNOWN) and, after a key was used,
the apply result (APPLIED, APPLY-FAILED) for the same ticket and plan hash. A change counts as
applied only when an APPLIED entry follows a PASS entry for the same ticket and plan hash; counts are
of distinct plan hashes, so reruns and PASSes that were never applied do not inflate them.

Retention: GOVERNANCE, 35 days (covers judging). The trade-off against COMPLIANCE and the
break-glass path are in infra/README.md and spikes/dogfood/README.md.
"""
from __future__ import annotations

import datetime as dt
import hashlib
import json
import pathlib
import re
import uuid
from typing import Any, Protocol

from jsonschema import Draft202012Validator, FormatChecker

GENESIS_HASH = "0" * 64
VERDICT_OUTCOMES = ("PASS", "REFUSE", "NEEDS-TWO", "UNKNOWN")
APPLY_OUTCOMES = ("APPLIED", "APPLY-FAILED")
OUTCOMES = VERDICT_OUTCOMES + APPLY_OUTCOMES
RETENTION = dt.timedelta(days=35)  # = infra/modules/dogfood_log retention_days (tested)
_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_CONTRACTS = pathlib.Path(__file__).resolve().parents[1] / "contracts"


def _validator(name: str) -> Draft202012Validator:
    schema = json.loads((_CONTRACTS / f"{name}.schema.json").read_text())
    return Draft202012Validator(schema, format_checker=FormatChecker())


_ENTRY_V = _validator("dogfood_entry")
_MINT_V = _validator("mint_record")


class KeyExists(Exception):
    """append() refused because the key already exists."""


class NonceReused(Exception):
    """A mint nonce was claimed twice."""


class ChainError(Exception):
    """The existing log is not a valid chain; refuse to extend it."""


class StoreError(Exception):
    """The store is not safe to use (e.g. bucket versioning is not Enabled)."""


def canonical(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def entry_hash(entry: dict) -> str:
    body = {k: v for k, v in entry.items() if k != "entry_hash"}
    return hashlib.sha256(canonical(body)).hexdigest()


# ---- stores ----------------------------------------------------------------

class Store(Protocol):
    def append(self, key: str, data: bytes) -> None: ...  # raises KeyExists
    def list_keys(self, prefix: str) -> list[str]: ...  # sorted, current objects only
    def get(self, key: str) -> bytes: ...
    # key -> (object versions, delete markers) for every key under prefix that has either.
    # A write-once key that is intact is exactly (1, 0).
    def version_info(self, prefix: str) -> dict[str, tuple[int, int]]: ...


class MemoryStore:
    """Test double with version semantics: simulate_* model what an attacker can do on S3."""

    def __init__(self) -> None:
        self._data: dict[str, bytes] = {}
        self._versions: dict[str, int] = {}
        self._markers: dict[str, int] = {}

    def append(self, key: str, data: bytes) -> None:
        if key in self._data:
            raise KeyExists(key)
        self._data[key] = bytes(data)
        self._versions[key] = self._versions.get(key, 0) + 1

    def list_keys(self, prefix: str) -> list[str]:
        return sorted(k for k in self._data if k.startswith(prefix))

    def get(self, key: str) -> bytes:
        return self._data[key]

    def version_info(self, prefix: str) -> dict[str, tuple[int, int]]:
        # direct `del _data[k]` in tests models permanent version deletion (no trace in versions)
        keys = {k for k in self._data if k.startswith(prefix)} | {k for k in self._markers if k.startswith(prefix)}
        return {k: (self._versions.get(k, 0) if k in self._data or self._markers.get(k) else 0,
                    self._markers.get(k, 0)) for k in sorted(keys)}

    def simulate_delete_marker(self, key: str) -> None:
        """A plain DELETE on a versioned bucket: the object disappears from listings, a marker stays."""
        self._data.pop(key, None)
        self._markers[key] = self._markers.get(key, 0) + 1

    def simulate_overwrite(self, key: str, data: bytes) -> None:
        """A second PUT of the same key (IfNoneMatch bypassed after a delete, or a race)."""
        self._data[key] = bytes(data)
        self._versions[key] = self._versions.get(key, 0) + 1


class S3ObjectLockStore:
    """Write-once keys in a versioned Object Lock bucket (GOVERNANCE, RETENTION).

    Requires bucket versioning Enabled (checked once, before the first call; Object Lock buckets
    always have it, and it cannot be suspended there). It does not turn versioning on: the minter
    has no PutBucketVersioning permission, and a bucket without it is refused, not repaired.
    """

    _EXISTS = {"PreconditionFailed", "ConditionalRequestConflict"}

    def __init__(self, s3_client, bucket: str, prefix: str = "", clock=None) -> None:
        self._s3, self._bucket, self._prefix = s3_client, bucket, prefix
        self._clock = clock or (lambda: dt.datetime.now(dt.timezone.utc))
        self._versioning_ok = False

    def _require_versioning(self) -> None:
        if self._versioning_ok:
            return
        status = self._s3.get_bucket_versioning(Bucket=self._bucket).get("Status")
        if status != "Enabled":
            raise StoreError(f"bucket versioning is {status or 'off'}, must be Enabled")
        self._versioning_ok = True

    def version_info(self, prefix: str) -> dict[str, tuple[int, int]]:
        self._require_versioning()
        counts: dict[str, list[int]] = {}
        kw = {"Bucket": self._bucket, "Prefix": self._prefix + prefix}
        while True:
            resp = self._s3.list_object_versions(**kw)
            for field, i in (("Versions", 0), ("DeleteMarkers", 1)):
                for v in resp.get(field, []):
                    counts.setdefault(v["Key"][len(self._prefix):], [0, 0])[i] += 1
            if not resp.get("IsTruncated"):
                return {k: (v[0], v[1]) for k, v in sorted(counts.items())}
            kw["KeyMarker"], kw["VersionIdMarker"] = resp["NextKeyMarker"], resp["NextVersionIdMarker"]

    def append(self, key: str, data: bytes) -> None:
        from botocore.exceptions import ClientError

        self._require_versioning()
        try:
            self._s3.put_object(
                Bucket=self._bucket,
                Key=self._prefix + key,
                Body=data,
                IfNoneMatch="*",
                # S3 requires Content-MD5 or x-amz-sdk-checksum-algorithm on any PUT that sets Object
                # Lock retention (S3 user guide, "Object Lock considerations"); explicit, not left to
                # the SDK version's default.
                ChecksumAlgorithm="SHA256",
                ObjectLockMode="GOVERNANCE",
                ObjectLockRetainUntilDate=self._clock() + RETENTION,
            )
        except ClientError as e:
            if e.response.get("Error", {}).get("Code") in self._EXISTS:
                raise KeyExists(key) from e
            raise

    def list_keys(self, prefix: str) -> list[str]:
        self._require_versioning()
        out: list[str] = []
        token = None
        while True:
            kw = {"Bucket": self._bucket, "Prefix": self._prefix + prefix}
            if token:
                kw["ContinuationToken"] = token
            resp = self._s3.list_objects_v2(**kw)
            out += [o["Key"][len(self._prefix):] for o in resp.get("Contents", [])]
            if not resp.get("IsTruncated"):
                return sorted(out)
            token = resp["NextContinuationToken"]

    def get(self, key: str) -> bytes:
        self._require_versioning()
        return self._s3.get_object(Bucket=self._bucket, Key=self._prefix + key)["Body"].read()


# ---- dogfood log -------------------------------------------------------------

_PREFIX = "dogfood/"


def _key(seq: int) -> str:
    return f"{_PREFIX}{seq:08d}.json"


_SEQ_KEY = re.compile(r"^dogfood/(\d{8})\.json$")


def _first_version_anomaly(store: Store) -> int | None:
    """Lowest seq whose key has a delete marker or other than exactly one version. A key that is not
    a well-formed entry key counts as seq 0. None when every key is write-once and intact."""
    bad = None
    for k, (versions, markers) in store.version_info(_PREFIX).items():
        if versions != 1 or markers:
            m = _SEQ_KEY.match(k)
            seq = int(m.group(1)) if m else 0
            bad = seq if bad is None else min(bad, seq)
    return bad


def _fmt_time(t: dt.datetime) -> str:
    if t.tzinfo is None or t.utcoffset() is None:
        raise ValueError("now must be timezone-aware")
    return t.astimezone(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


class DogfoodLog:
    def __init__(self, store: Store) -> None:
        self._store = store

    def _check(self, raw: bytes, seq: int, prev: str) -> dict | None:
        """Return the entry if raw is a valid entry at position seq chained to prev, else None."""
        try:
            e = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            return None
        if not isinstance(e, dict) or canonical(e) != raw or not _ENTRY_V.is_valid(e):
            return None
        if e["seq"] != seq or e["prev_hash"] != prev or e["entry_hash"] != entry_hash(e):
            return None
        return e

    def append(self, ticket_hash: str, plan_hash: str, outcome: str, now: dt.datetime) -> dict:
        for name, v in (("ticket_hash", ticket_hash), ("plan_hash", plan_hash)):
            if not isinstance(v, str) or not _HEX64.match(v):
                raise ValueError(f"{name} must be 64 lowercase hex chars")
        if outcome not in OUTCOMES:
            raise ValueError(f"outcome must be one of {OUTCOMES}")
        time = _fmt_time(now)

        keys = self._store.list_keys(_PREFIX)
        if _first_version_anomaly(self._store) is not None:
            raise ChainError("object versions show a deleted or overwritten entry; refusing to append")
        seq, prev = len(keys), GENESIS_HASH
        if keys:
            try:
                head_raw = self._store.get(keys[-1])
                before = json.loads(self._store.get(keys[-2]))["entry_hash"] if seq > 1 else GENESIS_HASH
                head = self._check(head_raw, seq - 1, before) if keys[-1] == _key(seq - 1) else None
            except (ValueError, KeyError, TypeError, UnicodeDecodeError):
                head = None
            if head is None:
                raise ChainError("existing log head is not valid; refusing to append")
            prev = head["entry_hash"]
        entry = {
            "seq": seq, "time": time, "ticket_hash": ticket_hash, "plan_hash": plan_hash,
            "outcome": outcome, "prev_hash": prev,
        }
        entry["entry_hash"] = entry_hash(entry)
        if not _ENTRY_V.is_valid(entry):  # defensive: never store a non-conforming entry
            raise ValueError("entry does not match dogfood_entry schema")
        self._store.append(_key(seq), canonical(entry))  # KeyExists on a concurrent writer
        return entry

    def _walk(self):
        """(entries, first_bad_seq): chain check over current objects, then object versions."""
        keys = self._store.list_keys(_PREFIX)
        try:
            anomaly = _first_version_anomaly(self._store)
        except Exception:
            return [], 0
        entries, bad = self._walk_chain(keys)
        if anomaly is not None and (bad is None or anomaly < bad):
            return entries[:anomaly], anomaly
        return entries, bad

    def _walk_chain(self, keys):
        prev, entries = GENESIS_HASH, []
        for i, k in enumerate(keys):
            try:
                raw = self._store.get(k)
            except Exception:
                return entries, i
            e = self._check(raw, i, prev) if k == _key(i) else None
            if e is None:
                return entries, i
            entries.append(e)
            prev = e["entry_hash"]
        return entries, None

    def verify(self) -> tuple[bool, int | None]:
        _, bad = self._walk()
        return (bad is None, bad)

    def head(self) -> tuple[int, str]:
        """(number of entries, entry_hash of the newest entry); (0, GENESIS_HASH) when empty.
        Raises ChainError when the chain does not verify: never anchor a broken log."""
        entries, bad = self._walk()
        if bad is not None:
            raise ChainError(f"chain does not verify at seq {bad}; no head")
        return (len(entries), entries[-1]["entry_hash"] if entries else GENESIS_HASH)

    def entries(self) -> list[dict]:
        """Every entry of the verified chain, oldest first. Raises ChainError when it does not verify."""
        entries, bad = self._walk()
        if bad is not None:
            raise ChainError(f"chain does not verify at seq {bad}")
        return entries

    def applied_plan_hashes(self) -> set[str]:
        """Distinct plan hashes with an APPLIED entry that follows a PASS entry for the same ticket and
        plan hash. Raises ChainError when the chain does not verify."""
        return _applied(self.entries())

    def has_anchor(self, count: int, head_hash: str) -> bool:
        """True when an independently recorded head (count entries, newest hash) is still in the
        verified chain: entry count-1 exists and has that hash. False on truncation below it,
        on any rewrite of history up to it, or when the chain does not verify."""
        if not isinstance(count, int) or count < 0 or not isinstance(head_hash, str):
            return False
        entries, bad = self._walk()
        if bad is not None:
            return False
        if count == 0:
            return head_hash == GENESIS_HASH
        return len(entries) >= count and entries[count - 1]["entry_hash"] == head_hash

    def export_markdown(self) -> str:
        entries, bad = self._walk()
        lines = [
            "# DOGFOOD",
            "",
            "Exported from the Object Lock log by scripts/export_dogfood.py. Do not edit by hand:",
            "`python scripts/export_dogfood.py --verify-file DOGFOOD.md` recomputes every hash below.",
            "",
            _MD_HEADER,
            "|---|---|---|---|---|---|---|",
        ]
        for e in entries:
            lines.append("| " + " | ".join(str(e[k]) for k in _MD_COLUMNS) + " |")
        lines.append("")
        if bad is None:
            head = entries[-1]["entry_hash"] if entries else GENESIS_HASH
            lines.append(f"Chain verified: {len(entries)} entries, head {head}")
            lines.append(f"Applied changes: {len(_applied(entries))} distinct plan hashes")
            lines.append("")
            lines.append(f"Dogfood-Head: {len(entries)} {head}")
        else:
            lines.append(f"Chain NOT VERIFIED: first bad seq {bad}")
        return "\n".join(lines) + "\n"


_MD_COLUMNS = ("seq", "time", "outcome", "ticket_hash", "plan_hash", "prev_hash", "entry_hash")
_MD_HEADER = "| " + " | ".join(_MD_COLUMNS) + " |"
_MD_ROW = re.compile(r"^\| (\d+) \| ([^|]+) \| ([A-Z-]+) \| ([a-f0-9]{64}) \| ([a-f0-9]{64}) \| ([a-f0-9]{64}) \| ([a-f0-9]{64}) \|$")


def _applied(entries: list[dict]) -> set[str]:
    passed, applied = set(), set()
    for e in entries:
        pair = (e["ticket_hash"], e["plan_hash"])
        if e["outcome"] == "PASS":
            passed.add(pair)
        elif e["outcome"] == "APPLIED" and pair in passed:
            applied.add(e["plan_hash"])
    return applied


def verify_markdown(text: str, expect_head: tuple[int, str] | None = None) -> tuple[bool, str | None]:
    """Re-verify an exported DOGFOOD.md: every row's entry_hash is recomputed, the chain must link from
    genesis, and the summary lines must match, so an edit that does not recompute the hashes fails.
    Without `expect_head` this proves only self-consistency: a rewrite of the whole history with
    recomputed hashes also verifies. Only an anchor recorded outside the file (a published
    Dogfood-Head, a stored head) ties it to the real log. Returns (True, None) or (False, problem)."""
    lines = text.splitlines()
    if _MD_HEADER not in lines:
        return False, "table header missing"
    start = lines.index(_MD_HEADER) + 2
    entries, prev, i = [], GENESIS_HASH, start
    while i < len(lines) and lines[i].startswith("|"):
        m = _MD_ROW.match(lines[i])
        if not m:
            return False, f"line {i + 1}: not an entry row"
        e = dict(zip(_MD_COLUMNS, m.groups()))
        e["seq"] = int(e["seq"])
        e["time"] = e["time"].strip()
        if (e["seq"] != len(entries) or e["prev_hash"] != prev or e["entry_hash"] != entry_hash(e)
                or not _ENTRY_V.is_valid(e)):
            return False, f"seq {len(entries)}: entry does not verify"
        entries.append(e)
        prev = e["entry_hash"]
        i += 1
    summary = [l for l in lines[i:] if l.strip()]
    want = [f"Chain verified: {len(entries)} entries, head {prev}",
            f"Applied changes: {len(_applied(entries))} distinct plan hashes",
            f"Dogfood-Head: {len(entries)} {prev}"]
    if summary != want:
        return False, "summary lines do not match the entries"
    if expect_head is not None:
        count, head = expect_head
        if not (count == 0 and head == GENESIS_HASH) and not (
                0 < count <= len(entries) and entries[count - 1]["entry_hash"] == head):
            return False, f"anchor {count}:{head} is not in the file"
    return True, None


# ---- mint ledger ----------------------------------------------------------

_MINT = "mint/"


class MintLedger:
    def __init__(self, store: Store) -> None:
        self._store = store

    @staticmethod
    def _key(nonce: str) -> str:
        try:
            if str(uuid.UUID(nonce)) != nonce:
                raise ValueError
        except (ValueError, AttributeError, TypeError):
            raise ValueError("nonce must be a canonical lowercase uuid") from None
        return f"{_MINT}{nonce}.json"

    def claim(self, nonce: str, record: dict) -> None:
        key = self._key(nonce)
        if not isinstance(record, dict) or record.get("nonce") != nonce:
            raise ValueError("record.nonce must equal nonce")
        errors = sorted(_MINT_V.iter_errors(record), key=lambda e: list(e.path))
        if errors:
            raise ValueError(f"invalid mint record: {errors[0].message}")
        # IfNoneMatch passes when the newest version is a delete marker, so check every version.
        if self._store.version_info(key).get(key, (0, 0)) != (0, 0):
            raise NonceReused(nonce)
        try:
            self._store.append(key, canonical(record))
        except KeyExists:
            raise NonceReused(nonce) from None
        if self._store.version_info(key).get(key) != (1, 0):  # a concurrent writer raced in
            raise NonceReused(nonce)

    def get(self, nonce: str) -> bytes:
        return self._store.get(self._key(nonce))

    def head(self) -> tuple[int, str]:
        """(number of mint records, sha256 over every (key, sha256(record bytes)) in key order).
        Removing, adding or altering any record changes it. Record it next to the dogfood head."""
        h = hashlib.sha256()
        keys = self._store.list_keys(_MINT)
        for k in keys:
            h.update(k.encode("utf-8") + b"\0" + hashlib.sha256(self._store.get(k)).hexdigest().encode() + b"\n")
        return (len(keys), h.hexdigest())
