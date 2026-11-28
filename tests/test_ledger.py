"""WP5/WP7: hash-chained dogfood log and single-use mint ledger."""
import datetime as dt
import hashlib
import importlib.util
import json
import pathlib
import uuid

import boto3
import pytest
from botocore.stub import Stubber
from hypothesis import HealthCheck, given, settings, strategies as st
from jsonschema import Draft202012Validator, FormatChecker

from minter.ledger import (
    GENESIS_HASH,
    DogfoodLog,
    KeyExists,
    MemoryStore,
    MintLedger,
    NonceReused,
    S3ObjectLockStore,
    canonical,
    entry_hash,
)

ROOT = pathlib.Path(__file__).resolve().parents[1]
T0 = dt.datetime(2026, 11, 1, 12, 0, 0, tzinfo=dt.timezone.utc)


def _validator(name):
    schema = json.loads((ROOT / "contracts" / f"{name}.schema.json").read_text())
    return Draft202012Validator(schema, format_checker=FormatChecker())


def h(i):
    return hashlib.sha256(str(i).encode()).hexdigest()


OUTCOMES = ["PASS", "REFUSE", "NEEDS-TWO", "UNKNOWN"]


def make_log(n=20):
    store = MemoryStore()
    log = DogfoodLog(store)
    for i in range(n):
        log.append(h(f"t{i}"), h(f"p{i}"), OUTCOMES[i % 4], T0 + dt.timedelta(minutes=i))
    return store, log


def keys(store):
    return store.list_keys("dogfood/")


def rewrite(store, key, entry):
    store._data[key] = canonical(entry)


def load(store, key):
    return json.loads(store.get(key))


def resealed(entry):
    entry = dict(entry)
    entry["entry_hash"] = entry_hash(entry)
    return entry


# ---- chain -----------------------------------------------------------------

def test_chain_of_20_verifies_and_matches_schema():
    store, log = make_log(20)
    assert log.verify() == (True, None)
    v = _validator("dogfood_entry")
    ks = keys(store)
    assert len(ks) == 20
    prev = GENESIS_HASH
    for i, k in enumerate(ks):
        e = load(store, k)
        assert list(v.iter_errors(e)) == []
        assert e["seq"] == i and e["prev_hash"] == prev
        body = {x: e[x] for x in e if x != "entry_hash"}
        assert e["entry_hash"] == hashlib.sha256(
            json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()
        ).hexdigest()
        prev = e["entry_hash"]
    assert load(store, ks[0])["prev_hash"] == "0" * 64


def test_empty_log_verifies():
    assert DogfoodLog(MemoryStore()).verify() == (True, None)


def test_append_rejects_bad_input():
    log = DogfoodLog(MemoryStore())
    with pytest.raises(ValueError):
        log.append("nothex", h(1), "PASS", T0)
    with pytest.raises(ValueError):
        log.append(h(1), h(2), "MAYBE", T0)
    with pytest.raises(ValueError):
        log.append(h(1), h(2), "PASS", dt.datetime(2026, 1, 1))  # naive time
    assert keys(log._store) == []


# ---- tamper detection ------------------------------------------------------

def test_edit_detected_at_seq():
    store, log = make_log(20)
    k = keys(store)[7]
    e = load(store, k)
    e["outcome"] = "PASS" if e["outcome"] != "PASS" else "REFUSE"
    rewrite(store, k, e)
    assert log.verify() == (False, 7)


def test_edit_with_recomputed_hash_detected_at_next_seq():
    store, log = make_log(20)
    k = keys(store)[7]
    e = load(store, k)
    e["outcome"] = "PASS" if e["outcome"] != "PASS" else "REFUSE"
    rewrite(store, k, resealed(e))
    assert log.verify() == (False, 8)


def test_deletion_detected():
    store, log = make_log(20)
    del store._data[keys(store)[5]]
    assert log.verify() == (False, 5)


def test_reorder_detected():
    store, log = make_log(20)
    ks = keys(store)
    a, b = store._data[ks[9]], store._data[ks[10]]
    store._data[ks[9]], store._data[ks[10]] = b, a
    assert log.verify() == (False, 9)


def test_insertion_detected():
    store, log = make_log(20)
    ks = keys(store)
    # forge an entry validly chained after seq 11 and shift the rest up by one
    forged = resealed({
        "seq": 12, "time": "2026-11-01T13:00:00Z", "ticket_hash": h("x"), "plan_hash": h("y"),
        "outcome": "PASS", "prev_hash": load(store, ks[11])["entry_hash"],
    })
    old = [store._data[k] for k in ks[12:]]
    rewrite(store, ks[12], forged)
    store._data["dogfood/00000020.json"] = b""
    for k, raw in zip(ks[13:] + ["dogfood/00000020.json"], old):
        store._data[k] = raw
    ok, bad = log.verify()
    assert not ok and bad == 13


def test_tampered_genesis_detected():
    store, log = make_log(3)
    k = keys(store)[0]
    e = load(store, k)
    e["prev_hash"] = h("evil")
    rewrite(store, k, resealed(e))
    assert log.verify() == (False, 0)


def test_garbage_bytes_detected():
    store, log = make_log(4)
    store._data[keys(store)[2]] = b"\xff\xfenot json"
    assert log.verify() == (False, 2)


def test_non_canonical_encoding_detected():
    store, log = make_log(4)
    k = keys(store)[1]
    store._data[k] = json.dumps(load(store, k), indent=2).encode()
    assert log.verify() == (False, 1)


def test_append_refuses_on_tampered_head():
    store, log = make_log(3)
    k = keys(store)[2]
    e = load(store, k)
    e["outcome"] = "UNKNOWN" if e["outcome"] != "UNKNOWN" else "PASS"
    rewrite(store, k, e)
    with pytest.raises(Exception):
        log.append(h(1), h(2), "PASS", T0)


def test_concurrent_append_collision_fails():
    store, log = make_log(2)
    # another writer took seq 2 between our head read and our put
    store._data["dogfood/00000002.json"] = b"{}"
    with pytest.raises(Exception):
        log.append(h(1), h(2), "PASS", T0)


@settings(max_examples=300, deadline=None, suppress_health_check=[HealthCheck.function_scoped_fixture])
@given(data=st.data())
def test_any_single_byte_change_fails_verify(data):
    store, log = make_log(5)
    ks = keys(store)
    k = data.draw(st.sampled_from(ks))
    raw = bytearray(store._data[k])
    pos = data.draw(st.integers(0, len(raw) - 1))
    new = data.draw(st.integers(0, 255).filter(lambda b: b != raw[pos]))
    raw[pos] = new
    store._data[k] = bytes(raw)
    ok, bad = log.verify()
    assert not ok
    assert bad == ks.index(k)


# ---- export ---------------------------------------------------------------

def test_export_markdown():
    store, log = make_log(5)
    md = log.export_markdown()
    lines = md.strip().splitlines()
    head = load(store, keys(store)[-1])["entry_hash"]
    assert "seq" in md and "time" in md and "outcome" in md
    assert sum(1 for l in lines if l.startswith("| ") and l.split("|")[1].strip().isdigit()) == 5
    assert head[:12] in md
    assert head in md  # full hashes
    assert lines[-4] == f"Chain verified: 5 entries, head {head}"
    assert lines[-3] == "Applied changes: 0 distinct plan hashes"
    assert lines[-1] == f"Dogfood-Head: 5 {head}"  # the anchor line for release commits


def test_export_reports_failure():
    store, log = make_log(5)
    del store._data[keys(store)[2]]
    assert "NOT VERIFIED" in log.export_markdown().strip().splitlines()[-1]


# ---- S3 store -------------------------------------------------------------

def _s3(versioning="Enabled"):
    """Client + stubber with the store's one-time versioning check already queued."""
    c = boto3.client("s3", region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="y")
    stub = Stubber(c)
    stub.add_response("get_bucket_versioning", {"Status": versioning} if versioning else {}, {"Bucket": "bkt"})
    return c, stub


def _body(b):
    import io
    from botocore.response import StreamingBody
    return {"Body": StreamingBody(io.BytesIO(b), len(b))}


def _versions(stub, prefix, versions=(), markers=(), params_prefix=None):
    """Queue one list_object_versions page: versions/markers are full keys."""
    stub.add_response(
        "list_object_versions",
        {"Versions": [{"Key": k, "VersionId": f"v{i}", "IsLatest": True} for i, k in enumerate(versions)],
         "DeleteMarkers": [{"Key": k, "VersionId": f"d{i}", "IsLatest": True} for i, k in enumerate(markers)],
         "IsTruncated": False},
        {"Bucket": "bkt", "Prefix": params_prefix or prefix},
    )


def test_s3_append_exact_params():
    c, stub = _s3()
    store = S3ObjectLockStore(c, "bkt", "butterfly/", clock=lambda: T0)
    stub.add_response(
        "put_object", {},
        {
            "Bucket": "bkt",
            "Key": "butterfly/dogfood/00000000.json",
            "Body": b"abc",
            "IfNoneMatch": "*",
            "ChecksumAlgorithm": "SHA256",
            "ObjectLockMode": "GOVERNANCE",
            "ObjectLockRetainUntilDate": T0 + dt.timedelta(days=35),
        },
    )
    with stub:
        store.append("dogfood/00000000.json", b"abc")
        stub.assert_no_pending_responses()


@pytest.mark.parametrize("code", ["PreconditionFailed", "ConditionalRequestConflict"])
def test_s3_existing_key_raises_key_exists(code):
    c, stub = _s3()
    store = S3ObjectLockStore(c, "bkt", "p/", clock=lambda: T0)
    stub.add_client_error("put_object", service_error_code=code, http_status_code=412)
    with stub, pytest.raises(KeyExists):
        store.append("k", b"x")


def test_s3_other_errors_propagate():
    from botocore.exceptions import ClientError
    c, stub = _s3()
    store = S3ObjectLockStore(c, "bkt", "p/", clock=lambda: T0)
    stub.add_client_error("put_object", service_error_code="AccessDenied", http_status_code=403)
    with stub, pytest.raises(ClientError):
        store.append("k", b"x")


def test_s3_list_and_get():
    c, stub = _s3()
    store = S3ObjectLockStore(c, "bkt", "p/")
    stub.add_response(
        "list_objects_v2",
        {"Contents": [{"Key": "p/dogfood/00000001.json"}], "IsTruncated": True, "NextContinuationToken": "t"},
        {"Bucket": "bkt", "Prefix": "p/dogfood/"},
    )
    stub.add_response(
        "list_objects_v2",
        {"Contents": [{"Key": "p/dogfood/00000000.json"}], "IsTruncated": False},
        {"Bucket": "bkt", "Prefix": "p/dogfood/", "ContinuationToken": "t"},
    )
    import io
    from botocore.response import StreamingBody
    stub.add_response(
        "get_object", {"Body": StreamingBody(io.BytesIO(b"hi"), 2)},
        {"Bucket": "bkt", "Key": "p/dogfood/00000000.json"},
    )
    with stub:
        assert store.list_keys("dogfood/") == ["dogfood/00000000.json", "dogfood/00000001.json"]
        assert store.get("dogfood/00000000.json") == b"hi"


# ---- mint ledger -----------------------------------------------------------

def record(nonce=None, **kw):
    r = {
        "nonce": nonce or str(uuid.uuid4()), "plan_hash": h("p"), "ticket_hash": h("t"),
        "credential_path": "session_policy", "expires_at": "2026-11-01T12:15:00Z",
        "policy_chars": 900, "resource_count": 3,
    }
    r.update(kw)
    return r


def test_claim_once_then_reuse_rejected():
    ledger = MintLedger(MemoryStore())
    r = record()
    ledger.claim(r["nonce"], r)
    with pytest.raises(NonceReused):
        ledger.claim(r["nonce"], record(r["nonce"], resource_count=1))
    assert json.loads(ledger.get(r["nonce"]))["resource_count"] == 3


def test_claim_rejects_invalid_record_and_mismatched_nonce():
    ledger = MintLedger(MemoryStore())
    with pytest.raises(ValueError):
        ledger.claim("not-a-uuid", record("not-a-uuid"))
    with pytest.raises(ValueError):
        ledger.claim(str(uuid.uuid4()), record())  # nonce mismatch
    bad = record(policy_chars=99999)
    with pytest.raises(ValueError):
        ledger.claim(bad["nonce"], bad)
    extra = record()
    extra["extra"] = 1
    with pytest.raises(ValueError):
        ledger.claim(extra["nonce"], extra)
    assert ledger._store.list_keys("") == []


def test_mint_ledger_does_not_pollute_dogfood_chain():
    store = MemoryStore()
    r = record()
    MintLedger(store).claim(r["nonce"], r)
    DogfoodLog(store).append(h(1), h(2), "PASS", T0)
    assert DogfoodLog(store).verify() == (True, None)


# ---- exporter script -------------------------------------------------------

def _script():
    spec = importlib.util.spec_from_file_location("export_dogfood", ROOT / "scripts" / "export_dogfood.py")
    m = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m)
    return m


def test_export_script_writes_file_from_store(tmp_path):
    store, log = make_log(3)
    out = tmp_path / "DOGFOOD.md"
    rc = _script().main(["--bucket", "b", "--prefix", "p/", "--out", str(out)], store=store)
    assert rc == 0 and out.read_text() == log.export_markdown()


def test_export_script_refuses_to_write_broken_chain(tmp_path):
    store, _ = make_log(3)
    del store._data[keys(store)[1]]
    out = tmp_path / "DOGFOOD.md"
    assert _script().main(["--bucket", "b", "--prefix", "p/", "--out", str(out)], store=store) != 0
    assert not out.exists()


# ---- head anchor (truncation of newest entries) ------------------------------

@pytest.mark.parametrize("n_removed", [1, 2, 5])
def test_removing_last_n_entries_changes_head(n_removed):
    store, log = make_log(10)
    count, head = log.head()
    assert count == 10 and head == load(store, keys(store)[-1])["entry_hash"]
    for k in keys(store)[-n_removed:]:
        del store._data[k]
    # the shorter chain still verifies: that is exactly the limit the anchor closes
    assert log.verify() == (True, None)
    assert log.head() != (count, head)
    assert log.head()[0] == 10 - n_removed
    assert not log.has_anchor(count, head)


def test_head_of_empty_log_is_genesis():
    log = DogfoodLog(MemoryStore())
    assert log.head() == (0, GENESIS_HASH)
    assert log.has_anchor(0, GENESIS_HASH)


def test_old_anchor_survives_appends_but_not_rewrite():
    store, log = make_log(5)
    anchor = log.head()
    log.append(h("x"), h("y"), "PASS", T0 + dt.timedelta(hours=1))
    assert log.head() != anchor and log.has_anchor(*anchor)
    # rewrite entry 4 and reseal the rest: chain verifies, the anchor does not
    rebuilt = MemoryStore()
    relog = DogfoodLog(rebuilt)
    for i, k in enumerate(keys(store)):
        e = load(store, k)
        relog.append(e["ticket_hash"], e["plan_hash"], "REFUSE" if i == 4 else e["outcome"], T0)
    assert relog.verify() == (True, None)
    assert not relog.has_anchor(*anchor)


def test_head_refuses_broken_chain():
    from minter.ledger import ChainError

    store, log = make_log(4)
    del store._data[keys(store)[1]]
    with pytest.raises(ChainError):
        log.head()
    assert not log.has_anchor(4, "0" * 64)


@pytest.mark.parametrize("bad", [(-1, GENESIS_HASH), ("3", GENESIS_HASH), (3, None), (99, GENESIS_HASH)])
def test_has_anchor_rejects_bad_input(bad):
    _, log = make_log(3)
    assert not log.has_anchor(*bad)


def test_mint_ledger_head_changes_on_removal_and_edit():
    store = MemoryStore()
    ml = MintLedger(store)
    assert ml.head()[0] == 0
    nonces = [str(uuid.uuid4()) for _ in range(3)]
    for n in nonces:
        ml.claim(n, record(n))
    count, head = ml.head()
    assert count == 3 and ml.head() == (count, head)  # deterministic
    k = f"mint/{nonces[-1]}.json"
    saved = store._data.pop(k)
    assert ml.head() != (count, head)
    store._data[k] = saved + b" "
    assert ml.head() != (count, head)
    store._data[k] = saved
    assert ml.head() == (count, head)


def test_export_script_prints_head_and_checks_anchors(tmp_path, capsys):
    store, log = make_log(4)
    count, head = log.head()
    out = tmp_path / "DOGFOOD.md"
    assert _script().main(["--bucket", "b", "--out", str(out), "--expect-head", f"2:{load(store, keys(store)[1])['entry_hash']}"],
                          store=store) == 0
    assert f"Dogfood-Head: {count} {head}" in capsys.readouterr().out
    assert f"Dogfood-Head: {count} {head}" in out.read_text()
    # truncate the newest two entries: an export that checks the published anchor refuses
    for k in keys(store)[-2:]:
        del store._data[k]
    out2 = tmp_path / "D2.md"
    assert _script().main(["--bucket", "b", "--out", str(out2), "--expect-head", f"{count}:{head}"], store=store) != 0
    assert not out2.exists()



# ---- S3 versions: delete markers and overwrites are tampering ---------------------

@pytest.mark.parametrize("status", ["Suspended", None])
def test_s3_store_requires_versioning(status):
    from minter.ledger import StoreError

    c, stub = _s3(versioning=status)
    store = S3ObjectLockStore(c, "bkt", "p/", clock=lambda: T0)
    with stub, pytest.raises(StoreError):
        store.append("k", b"x")


def test_s3_versioning_checked_once():
    c, stub = _s3()
    store = S3ObjectLockStore(c, "bkt", "p/")
    for _ in range(2):
        stub.add_response("list_objects_v2", {"IsTruncated": False}, {"Bucket": "bkt", "Prefix": "p/x"})
    with stub:
        store.list_keys("x")
        store.list_keys("x")
        stub.assert_no_pending_responses()


def test_s3_version_info_counts_and_paginates():
    c, stub = _s3()
    store = S3ObjectLockStore(c, "bkt", "p/")
    stub.add_response(
        "list_object_versions",
        {"Versions": [{"Key": "p/dogfood/a", "VersionId": "1"}, {"Key": "p/dogfood/a", "VersionId": "2"}],
         "IsTruncated": True, "NextKeyMarker": "p/dogfood/a", "NextVersionIdMarker": "2"},
        {"Bucket": "bkt", "Prefix": "p/dogfood/"},
    )
    stub.add_response(
        "list_object_versions",
        {"Versions": [{"Key": "p/dogfood/b", "VersionId": "3"}],
         "DeleteMarkers": [{"Key": "p/dogfood/c", "VersionId": "4"}], "IsTruncated": False},
        {"Bucket": "bkt", "Prefix": "p/dogfood/", "KeyMarker": "p/dogfood/a", "VersionIdMarker": "2"},
    )
    with stub:
        assert store.version_info("dogfood/") == {"dogfood/a": (2, 0), "dogfood/b": (1, 0), "dogfood/c": (0, 1)}
        stub.assert_no_pending_responses()


def _entries(n):
    _, log = make_log(n)
    return [canonical(load(log._store, k)) for k in keys(log._store)]


def _stub_walk(stub, raws, versions=None, markers=()):
    full = [f"p/dogfood/{i:08d}.json" for i in range(len(raws))]
    stub.add_response("list_objects_v2", {"Contents": [{"Key": k} for k in full], "IsTruncated": False},
                      {"Bucket": "bkt", "Prefix": "p/dogfood/"})
    _versions(stub, "p/dogfood/", versions if versions is not None else full, markers)
    for k, raw in zip(full, raws):
        stub.add_response("get_object", _body(raw), {"Bucket": "bkt", "Key": k})


def test_s3_verify_clean_chain():
    c, stub = _s3()
    _stub_walk(stub, _entries(2))
    with stub:
        assert DogfoodLog(S3ObjectLockStore(c, "bkt", "p/")).verify() == (True, None)


def test_s3_verify_flags_overwritten_key():
    """Two versions of entry 1 (an overwrite with GOVERNANCE bypass, or a re-put): tampered at 1."""
    c, stub = _s3()
    full = [f"p/dogfood/{i:08d}.json" for i in range(3)]
    _stub_walk(stub, _entries(3), versions=full + [full[1]])
    with stub:
        assert DogfoodLog(S3ObjectLockStore(c, "bkt", "p/")).verify() == (False, 1)


def test_s3_verify_flags_delete_marker_on_newest_entry():
    """Newest entry deleted (delete marker): the listing shows a valid shorter chain, versions do not."""
    c, stub = _s3()
    full = [f"p/dogfood/{i:08d}.json" for i in range(3)]
    raws = _entries(3)[:2]
    stub.add_response("list_objects_v2", {"Contents": [{"Key": k} for k in full[:2]], "IsTruncated": False},
                      {"Bucket": "bkt", "Prefix": "p/dogfood/"})
    _versions(stub, "p/dogfood/", full, markers=[full[2]])
    for k, raw in zip(full, raws):
        stub.add_response("get_object", _body(raw), {"Bucket": "bkt", "Key": k})
    with stub:
        assert DogfoodLog(S3ObjectLockStore(c, "bkt", "p/")).verify() == (False, 2)


def test_append_refuses_when_versions_show_tampering():
    from minter.ledger import ChainError

    store, log = make_log(3)
    store.simulate_delete_marker(keys(store)[-1])
    assert log.verify() == (False, 2)
    with pytest.raises(ChainError):
        log.append(h("a"), h("b"), "PASS", T0)


def test_memory_store_overwrite_flagged():
    store, log = make_log(3)
    store.simulate_overwrite(keys(store)[0], store.get(keys(store)[0]))
    assert log.verify() == (False, 0)
    assert not log.has_anchor(*(3, load(store, keys(store)[-1])["entry_hash"]))


def test_mint_nonce_reuse_after_delete_marker_refused_with_s3():
    """IfNoneMatch passes when the newest version is a delete marker; the ledger must still refuse."""
    n = str(uuid.uuid4())
    key = f"p/mint/{n}.json"
    c, stub = _s3()
    _versions(stub, key, versions=[key], markers=[key])
    with stub, pytest.raises(NonceReused):
        MintLedger(S3ObjectLockStore(c, "bkt", "p/", clock=lambda: T0)).claim(n, record(n))
        stub.assert_no_pending_responses()  # no put_object was attempted


def test_mint_claim_with_s3_checks_versions_before_and_after():
    n = str(uuid.uuid4())
    key = f"p/mint/{n}.json"
    c, stub = _s3()
    _versions(stub, key)  # nothing there
    stub.add_response("put_object", {}, None)
    _versions(stub, key, versions=[key])  # exactly one version afterwards
    with stub:
        MintLedger(S3ObjectLockStore(c, "bkt", "p/", clock=lambda: T0)).claim(n, record(n))
        stub.assert_no_pending_responses()


def test_mint_claim_refused_if_second_version_appears():
    n = str(uuid.uuid4())
    key = f"p/mint/{n}.json"
    c, stub = _s3()
    _versions(stub, key)
    stub.add_response("put_object", {}, None)
    _versions(stub, key, versions=[key, key])  # a concurrent writer raced past IfNoneMatch
    with stub, pytest.raises(NonceReused):
        MintLedger(S3ObjectLockStore(c, "bkt", "p/", clock=lambda: T0)).claim(n, record(n))


def test_mint_nonce_reuse_after_delete_marker_refused_in_memory():
    store = MemoryStore()
    ml = MintLedger(store)
    n = str(uuid.uuid4())
    ml.claim(n, record(n))
    store.simulate_delete_marker(f"mint/{n}.json")
    with pytest.raises(NonceReused):
        ml.claim(n, record(n))


def test_append_requires_verified_history():
    from minter.ledger import ChainError

    store, log = make_log(4)
    store._data[keys(store)[0]] = b"unreadable legacy record"
    before = keys(store)
    assert log.verify() == (False, 0)
    with pytest.raises(ChainError):
        log.append(h("ticket"), h("plan"), "PASS", T0)
    assert keys(store) == before
