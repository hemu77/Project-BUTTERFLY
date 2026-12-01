"""Offline saved-plan gate. Construct only inside the trusted runner process."""
from __future__ import annotations

from contextlib import AbstractContextManager, closing, contextmanager
from copy import deepcopy
from dataclasses import asdict, dataclass
from datetime import UTC, datetime, timedelta
from hashlib import sha256
import json
import os
from pathlib import Path
import re
import sqlite3
import subprocess
from tempfile import TemporaryDirectory
from typing import Any, Callable, Generic, Protocol, TypeVar
from uuid import uuid4

from engine.comparator import decide
from engine.lookups import Estate, run_mandatory
from engine.pipeline import effect_from_plan
from engine.signatures import own_resource_patterns
from engine.types import KEY_TTL_SECONDS, Claim, CredentialPath, Outcome
from minter.formal_check import FormalCheckFailed, passed as formal_check_passed
from minter.policy import build_policy, serialize


class RunRefused(RuntimeError):
    """Public refusal. Details from adapters and Terraform stay private."""


class DogfoodWriter(Protocol):
    """minter.ledger.DogfoodLog: append one hash-chained entry or raise."""

    def append(self, ticket_hash: str, plan_hash: str, outcome: str, now: datetime) -> dict: ...

    def entries(self) -> list[dict]: ...  # the whole verified chain; raises when it does not verify


DOGFOOD_WRITE_FAILED = "dogfood log write failed"
DOGFOOD_PASS_MISSING = "dogfood log does not hold this PASS"
FORMAL_CHECK_FAILED = "formal policy check failed"

_SHA256 = re.compile(r"[a-f0-9]{64}")
_SHOW_ENV = frozenset({"APPDATA", "HOME", "LANG", "LOCALAPPDATA", "PATH", "SYSTEMROOT",
                       "TEMP", "TMP", "TMPDIR", "USERPROFILE", "WINDIR"})


@dataclass(frozen=True)
class TerraformShow:
    """Decode a saved plan with the trusted planner's initialized Terraform directory."""

    executable: Path
    workdir: Path

    def __post_init__(self) -> None:
        if not self.executable.is_absolute() or not self.workdir.is_absolute():
            raise ValueError("Terraform executable and workdir must be absolute paths")

    def __call__(self, snapshot: Path) -> Any:
        if not snapshot.is_absolute():
            raise RunRefused("saved plan snapshot must be an absolute path")
        try:
            result = subprocess.run(
                [str(self.executable), "show", "-json", str(snapshot)], cwd=self.workdir,
                env={key: value for key, value in os.environ.items() if key.upper() in _SHOW_ENV},
                stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, check=True, timeout=60,
            )
            plan_json = json.loads(result.stdout)
            if not isinstance(plan_json, dict):
                raise ValueError
            return plan_json
        except (OSError, ValueError, subprocess.SubprocessError):
            raise RunRefused("Terraform could not decode saved plan") from None


@dataclass(frozen=True)
class ConfirmedClaim:
    confirmation_id: str
    author_id: str
    claim: Claim
    approved_plan_hash: str


@dataclass(frozen=True)
class _Authorization:
    nonce: str
    confirmation_id: str
    plan_hash: str
    binding: str
    expires_at: float


GROUP_BUSY = "group change in progress"


class AuthorizationStore:
    """Single-host, durable store on a private local filesystem.

    Group locks (attacks A402, FAILURES.md 2026-11-30): the floor check counts live group members,
    so two changes to one group evaluated before either lands would both count the same capacity.
    An authorization therefore takes one lock row per group its plan touches, in the same
    transaction as the authorization row, and holds it until its apply has finished (success or
    failure) or the authorization expires; a second authorization for any of those groups is
    refused (GROUP_BUSY) meanwhile. Consume re-checks that this authorization still holds all of
    its locks. Live mapping for a DynamoDB-backed store: one TransactWriteItems with a Put of the
    authorization (attribute_not_exists) and, per group, a Put of the lock item conditioned on
    attribute_not_exists(pk) OR expires_at <= :now; consume adds a ConditionCheck per lock item
    (nonce = :nonce); release is a DeleteItem conditioned on nonce = :nonce.
    """

    def __init__(self, path: Path):
        self._path = path.resolve()
        with closing(sqlite3.connect(self._path)) as db, db:
            db.execute("""CREATE TABLE IF NOT EXISTS authorizations (
                nonce TEXT PRIMARY KEY,
                confirmation_id TEXT UNIQUE NOT NULL,
                plan_hash TEXT NOT NULL,
                binding TEXT NOT NULL,
                expires_at REAL NOT NULL,
                used INTEGER NOT NULL DEFAULT 0
            )""")
            db.execute("""CREATE TABLE IF NOT EXISTS group_locks (
                grp TEXT PRIMARY KEY,
                nonce TEXT NOT NULL,
                expires_at REAL NOT NULL
            )""")

    def _create(self, record: _Authorization, groups: tuple[str, ...], now: datetime) -> None:
        """Insert the authorization and lock every group, all or nothing."""
        if not groups or any(not isinstance(g, str) or not g for g in groups):
            raise RunRefused("authorization needs the plan's groups")
        with closing(sqlite3.connect(self._path)) as db, db:
            try:
                db.execute(
                    """INSERT INTO authorizations (nonce, confirmation_id, plan_hash, binding, expires_at)
                       VALUES (:nonce, :confirmation_id, :plan_hash, :binding, :expires_at)""",
                    asdict(record),
                )
            except sqlite3.IntegrityError:
                raise RunRefused("confirmation already authorized") from None
            for group in sorted(set(groups)):
                db.execute("DELETE FROM group_locks WHERE grp = ? AND expires_at <= ?", (group, now.timestamp()))
                try:
                    db.execute("INSERT INTO group_locks (grp, nonce, expires_at) VALUES (?, ?, ?)",
                               (group, record.nonce, record.expires_at))
                except sqlite3.IntegrityError:
                    raise RunRefused(GROUP_BUSY) from None

    def _release(self, nonce: str) -> None:
        with closing(sqlite3.connect(self._path)) as db, db:
            db.execute("DELETE FROM group_locks WHERE nonce = ?", (nonce,))

    def _load(self, nonce: str) -> _Authorization:
        with closing(sqlite3.connect(self._path)) as db:
            row = db.execute(
                """SELECT nonce, confirmation_id, plan_hash, binding, expires_at
                   FROM authorizations WHERE nonce = ? AND used = 0""",
                (nonce,),
            ).fetchone()
        if row is None:
            raise RunRefused("authorization unavailable")
        return _Authorization(*row)

    def _consume(self, record: _Authorization, groups: tuple[str, ...], now: datetime) -> None:
        with closing(sqlite3.connect(self._path)) as db, db:
            held = {row[0] for row in db.execute(
                "SELECT grp FROM group_locks WHERE nonce = ? AND expires_at > ?", (record.nonce, now.timestamp()))}
            if not groups or held != set(groups):
                raise RunRefused("authorization unavailable")
            update = db.execute(
                """UPDATE authorizations SET used = 1
                   WHERE nonce = :nonce AND confirmation_id = :confirmation_id
                   AND plan_hash = :plan_hash AND binding = :binding
                   AND expires_at = :expires_at AND expires_at > :now AND used = 0""",
                {**asdict(record), "now": now.timestamp()},
            )
            if update.rowcount != 1:
                raise RunRefused("authorization unavailable")


def _digest(data: bytes) -> str:
    return sha256(data).hexdigest()


def _json_digest(value: Any) -> str:
    return _digest(json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode())


@contextmanager
def _refuse_on_error():
    try:
        yield
    except RunRefused:
        raise
    except Exception:
        raise RunRefused("trusted runner operation failed") from None


def _check_snapshot(snapshot: Path, expected_hash: str) -> None:
    if _digest(snapshot.read_bytes()) != expected_hash:
        raise RunRefused("saved plan hash mismatch")


def _check_expiry(record: _Authorization, now: datetime) -> None:
    if now.timestamp() >= record.expires_at:
        raise RunRefused("authorization expired")


_Credential = TypeVar("_Credential")
_Result = TypeVar("_Result")


class Runner(Generic[_Credential, _Result]):
    """Bind a trusted confirmation and policy to a single use of exact saved-plan bytes."""

    def __init__(
        self, *, store: AuthorizationStore, staging: Path,
        confirm: Callable[[str], ConfirmedClaim | None], show: Callable[[Path], Any],
        issue: Callable[[str, CredentialPath, datetime], AbstractContextManager[_Credential]],
        apply: Callable[[Path, _Credential], _Result], estate: Estate, provider_schema: Any,
        policy_target: dict[str, Any], author_daily_used: Callable[[str], int],
        findings: Callable[[str, str], tuple[str, ...]],
        dogfood: DogfoodWriter | None,
        apply_succeeded: Callable[[_Result], bool] | None = None,
        formal_check: Callable[[str, Claim, Any], Any] | None = None,
        clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    ):
        """`dogfood` is required and explicit: the locked log (minter.ledger.DogfoodLog over
        S3ObjectLockStore, built from the minter's own identity, never a minted key), or None only
        where nothing real is changed (offline tests, attack runs, pre-dogfood spikes).
        With a log, `apply_succeeded(result)` is required: it decides APPLIED or APPLY-FAILED.
        `formal_check(policy, claim, effect)` (minter.formal_check.FormalChecker): IAM Access Analyzer
        checks the exact policy string before an authorization exists; it must return records that all
        PASS (formal_check.passed). Anything else refuses (FORMAL_CHECK_FAILED). The records are kept
        in `last_aa_checks` for the mint record. None = no formal check (offline tests and attack runs;
        the live path turns it on, minter.formal_check.AA_CHECK_DEFAULT_ON)."""
        if dogfood is not None and not callable(apply_succeeded):
            raise ValueError("a dogfood log needs apply_succeeded to record the apply result")
        self._store, self._staging = store, staging.resolve()
        self._confirm, self._show = confirm, show
        self._issue, self._apply = issue, apply
        self._estate = estate
        self._provider_schema = deepcopy(provider_schema)
        self._policy_target = deepcopy(policy_target)
        self._author_daily_used, self._clock = author_daily_used, clock
        self._findings = findings
        self._dogfood = dogfood
        self._apply_succeeded = apply_succeeded
        self._formal_check = formal_check
        self.last_dogfood_entry: dict | None = None
        self.last_aa_checks: list[dict] | None = None

    def _now(self) -> datetime:
        now = self._clock()
        if now.utcoffset() is None:
            raise RunRefused("trusted clock must include a timezone")
        return now.astimezone(UTC)

    @contextmanager
    def _snapshot(self, source: Path, expected_hash: str):
        data = source.read_bytes()
        if _digest(data) != expected_hash:
            raise RunRefused("saved plan hash mismatch")
        with TemporaryDirectory(dir=self._staging) as directory:
            snapshot = Path(directory) / "saved.tfplan"
            snapshot.write_bytes(data)
            snapshot.chmod(0o400)
            plan_json = deepcopy(self._show(snapshot))
            _check_snapshot(snapshot, expected_hash)
            yield snapshot, data, plan_json

    def _confirmed(self, confirmation_id: str, plan_hash: str) -> ConfirmedClaim:
        confirmed = deepcopy(self._confirm(confirmation_id))
        if (not isinstance(confirmed, ConfirmedClaim) or confirmed.confirmation_id != confirmation_id
                or not isinstance(confirmed.author_id, str) or not confirmed.author_id
                or not isinstance(confirmed.claim, Claim) or confirmed.claim.confirmed_by_author is not True):
            raise RunRefused("trusted author confirmation unavailable")
        ticket_hash = confirmed.claim.ticket_hash
        if not isinstance(ticket_hash, str) or not _SHA256.fullmatch(ticket_hash):
            raise RunRefused("invalid confirmed ticket hash")
        if confirmed.approved_plan_hash != plan_hash:
            raise RunRefused("trusted author confirmed a different saved plan")
        return confirmed

    def _evaluate(self, expected: ConfirmedClaim, data: bytes, plan_json: Any,
                  seen: dict | None = None) -> tuple[str, CredentialPath, str, tuple[str, ...]]:
        plan_hash = _digest(data)
        confirmed = self._confirmed(expected.confirmation_id, plan_hash)
        if _json_digest(asdict(confirmed)) != _json_digest(asdict(expected)):
            raise RunRefused("confirmation changed during evaluation")
        claim = confirmed.claim
        effect = effect_from_plan(plan_json, data, self._provider_schema, claim)
        if seen is not None:
            seen["effect"] = effect
        lookups = run_mandatory(effect, self._estate, claim=claim, now=self._now())
        findings = self._findings(effect.plan_hash, claim.ticket_hash)
        if not isinstance(findings, tuple) or any(not isinstance(item, str) or not item for item in findings):
            raise RunRefused("trusted findings unavailable")
        own = own_resource_patterns(tuple(self._policy_target["butterfly_arns"]),
                                    self._policy_target["state_bucket"])
        verdict = decide(claim, effect, lookups, agent_findings=findings,
                         author_daily_used=self._author_daily_used(confirmed.author_id), now=self._now(),
                         own_arns=own, estate=(self._policy_target["account_id"],
                                               self._policy_target["region"]))
        if seen is not None:
            seen["outcome"] = verdict.outcome
        if verdict.outcome is not Outcome.PASS:
            raise RunRefused(f"saved plan verdict is {verdict.outcome.value}")
        if verdict.plan_hash != plan_hash or verdict.ticket_hash != claim.ticket_hash:
            raise RunRefused("saved plan verdict binding mismatch")
        policy = serialize(build_policy(effect, **self._policy_target), verdict.credential_path)
        binding = _json_digest((asdict(confirmed), verdict.credential_path, _digest(policy.encode())))
        groups = tuple(sorted({c.group for c in effect.changes}))
        if not groups or any(not isinstance(g, str) or not g for g in groups):
            raise RunRefused("saved plan groups unavailable")
        return policy, verdict.credential_path, binding, groups

    def _formal(self, policy: str, claim: Claim, effect: Any) -> None:
        """IAM Access Analyzer on the exact policy the authorization binds. Fails closed."""
        if self._formal_check is None:
            return
        try:
            records = self._formal_check(policy, claim, effect)
        except FormalCheckFailed as e:
            self.last_aa_checks = deepcopy(e.records)
            raise RunRefused(FORMAL_CHECK_FAILED) from None
        except Exception as e:
            self.last_aa_checks = [{"check": "formal_check", "result": "ERROR", "reasons": [type(e).__name__]}]
            raise RunRefused(FORMAL_CHECK_FAILED) from None
        self.last_aa_checks = deepcopy(records) if isinstance(records, list) else []
        if not formal_check_passed(records):
            if all(isinstance(r, dict) and r.get("result") == "PASS" for r in self.last_aa_checks):
                self.last_aa_checks.append({"check": "formal_check", "result": "ERROR",
                                            "reasons": ["incomplete or malformed check records"]})
            raise RunRefused(FORMAL_CHECK_FAILED)

    def _log(self, ticket_hash: str, plan_hash: str, outcome: Outcome | str) -> None:
        if self._dogfood is None:
            return
        value = outcome.value if isinstance(outcome, Outcome) else outcome
        try:
            entry = self._dogfood.append(ticket_hash, plan_hash, value, self._now())
        except Exception:
            raise RunRefused(DOGFOOD_WRITE_FAILED) from None
        self.last_dogfood_entry = entry

    def _check_logged_pass(self, ticket_hash: str, plan_hash: str) -> None:
        """Before a key: the whole chain verifies and its newest entry for this ticket and plan is PASS."""
        if self._dogfood is None:
            return
        try:
            entries = self._dogfood.entries()
            latest = [e for e in entries if e["ticket_hash"] == ticket_hash and e["plan_hash"] == plan_hash][-1]
            ok = latest["outcome"] == Outcome.PASS.value
        except Exception:
            ok = False
        if not ok:
            raise RunRefused(DOGFOOD_PASS_MISSING)

    def authorize(self, source: Path, expected_plan_hash: str, confirmation_id: str) -> str:
        """Return an opaque nonce after the offline gate returns PASS.

        Dogfood log (one entry per authorize call that has a trusted confirmation): the entry is the
        verdict's outcome (REFUSE, NEEDS-TWO, UNKNOWN), UNKNOWN for any other failure after the
        confirmation (snapshot, Terraform decode, lookups, policy builder), or PASS. The PASS entry is
        written BEFORE the single-use authorization exists, so no key can ever be minted (apply needs
        that authorization) without a PASS entry already in the locked log. Exactly one write is
        attempted; if it fails, the call is refused (fail closed) and no authorization is created.
        A PASS entry whose authorization then fails to be recorded over-reports, never under-reports.
        Calls with no trusted confirmation are refused without an entry: there is no ticket hash
        the author stands behind to record.
        """
        with _refuse_on_error():
            if not isinstance(expected_plan_hash, str) or not _SHA256.fullmatch(expected_plan_hash):
                raise RunRefused("invalid saved plan hash")
            if not isinstance(confirmation_id, str) or not 0 < len(confirmation_id) <= 256:
                raise RunRefused("invalid confirmation id")
            confirmed = self._confirmed(confirmation_id, expected_plan_hash)
            ticket_hash = confirmed.claim.ticket_hash
            seen: dict = {}
            logged = False
            self.last_aa_checks = None
            try:
                with self._snapshot(source, expected_plan_hash) as (snapshot, data, plan_json):
                    policy, _, binding, groups = self._evaluate(confirmed, data, plan_json, seen)
                    # Before the PASS entry and the authorization: a refusal here logs UNKNOWN and
                    # leaves nothing to apply. apply() re-derives the policy and the binding (which
                    # includes its digest) must match, so the issued policy is the checked one.
                    self._formal(policy, confirmed.claim, seen["effect"])
                    _check_snapshot(snapshot, expected_plan_hash)
                    expires_at = self._now() + timedelta(seconds=KEY_TTL_SECONDS)
                    record = _Authorization(str(uuid4()), confirmation_id, expected_plan_hash, binding,
                                            expires_at.timestamp())
                    logged = True
                    self._log(ticket_hash, expected_plan_hash, Outcome.PASS)
                    self._store._create(record, groups, self._now())
                    return record.nonce
            except BaseException:
                if not logged:
                    outcome = seen.get("outcome", Outcome.UNKNOWN)
                    if outcome is Outcome.PASS:  # PASS verdict, later failure (e.g. builder): refused
                        outcome = Outcome.UNKNOWN
                    self._log(ticket_hash, expected_plan_hash, outcome)
                raise

    def _check(self, record: _Authorization, binding: str, snapshot: Path) -> None:
        if binding != record.binding:
            raise RunRefused("authorization binding mismatch")
        _check_snapshot(snapshot, record.plan_hash)
        _check_expiry(record, self._now())

    def _succeeded(self, result: Any) -> bool:
        try:
            return self._apply_succeeded(result) is True
        except Exception:
            return False

    def apply(self, nonce: str, source: Path) -> _Result:
        """Recheck, consume, then use the saved plan through trusted callbacks.

        Dogfood: once the key is issued and the apply callback has run, one entry records the result
        for the same ticket and plan hash: APPLIED, or APPLY-FAILED if the callback raised or
        apply_succeeded says no. Just before the key the whole chain is re-read and must verify with
        this ticket and plan's PASS as their newest entry (else DOGFOOD_PASS_MISSING, no key). A
        refusal before the key writes nothing (the PASS entry stands
        alone: not applied). If that write fails the call raises DOGFOOD_WRITE_FAILED; the change
        is then not counted as applied."""
        with _refuse_on_error():
            record = self._store._load(nonce)
            _check_expiry(record, self._now())
            confirmed = self._confirmed(record.confirmation_id, record.plan_hash)
            ticket_hash = confirmed.claim.ticket_hash
            with self._snapshot(source, record.plan_hash) as (snapshot, data, plan_json):
                policy, path, binding, groups = self._evaluate(confirmed, data, plan_json)
                self._check(record, binding, snapshot)
                self._store._consume(record, groups, self._now())
                try:  # consumed: the group locks go when this apply is over, whatever its result
                    self._check(record, binding, snapshot)
                    self._check_logged_pass(ticket_hash, record.plan_hash)
                    expires_at = datetime.fromtimestamp(record.expires_at, UTC)
                    with self._issue(policy, path, expires_at) as credential:
                        _, _, binding, _ = self._evaluate(confirmed, data, plan_json)
                        self._check(record, binding, snapshot)
                        try:
                            result = self._apply(snapshot, credential)
                        except BaseException:
                            self._log(ticket_hash, record.plan_hash, "APPLY-FAILED")
                            raise
                        if self._dogfood is not None:
                            ok = self._succeeded(result)
                            self._log(ticket_hash, record.plan_hash, "APPLIED" if ok else "APPLY-FAILED")
                        return result
                    raise RunRefused("credential adapter suppressed a failure")
                finally:
                    self._store._release(record.nonce)
