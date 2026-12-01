"""Mandatory lookups: run by code against LIVE AWS (never Terraform state).

Every lookup that fails, is throttled or returns None is recorded in
`LookupResults.missing` as "<lookup>:<address>"; the comparator turns that into UNKNOWN.
`run_mandatory` never raises. Boto3Estate is read-only (Get*/List*/Describe* only).

Live tags (drift check): the verdict reads env, group and role from the plan's `before` tags, and a
plan made with -refresh=false takes `before` from Terraform state. For every change to an existing
resource (delete, replace, update) the target's live tags are read by ARN and must agree with the
plan's env, group and role exactly; a mismatch, an absent resource or a failed read is recorded in
`missing` as "live_tags:<address>" (-> UNKNOWN). Not compared: min_capacity, which the floor lookup
already reads live from every member of the group. (attacks A416, FAILURES.md 2026-11-30.)

Known limitation: `dependents` sees only declared links (Lambda event source mappings, incl.
mappings on every stream ListStreams returns for a DynamoDB table (older ones included), the table's Kinesis streaming destinations, and
`depends_on` tags). S3 event notifications are not checked. Runtime dependencies (a service calling a function by name, hard-coded
ARNs, DNS) are invisible; that is why the agent's usage evidence exists as well.
"""
from __future__ import annotations

import datetime as dt
import math
import re
from enum import Enum
from typing import Any, Callable, Optional, Protocol, runtime_checkable

from botocore.exceptions import ClientError

from engine import tagkeys
from engine.types import (
    Action, BackupStatus, Change, Claim, EffectSet, GroupCapacity, LookupResults, Qualifier,
    UsageEvidence,
)

MANDATORY: dict[Action, tuple[str, ...]] = {
    Action.DELETE: ("capacity", "dependents", "backup"),
    Action.REPLACE: ("capacity", "dependents", "backup"),
    Action.UPDATE: ("capacity", "dependents"),
    Action.CREATE: (),
}

# Types that hold no data: re-applying the configuration recreates them exactly, so there is
# nothing to back up and the "backup" lookup is skipped. Explicit allow-list: a type that is
# not listed here (including any stateful type nobody thought of) still needs a backup lookup.
STATELESS_TYPES: frozenset[str] = frozenset({"aws_lambda_function"})

# Tagging-API resource type filter per Terraform type, so a group's live count is not inflated
# by other resources (alarms, queues, log groups) that carry the same `group` tag.
TAGGING_TYPE_FILTER: dict[str, str] = {
    "aws_lambda_function": "lambda:function",
    "aws_dynamodb_table": "dynamodb:table",
    "aws_s3_bucket": "s3",
}


# Tag keys the verdict takes from the plan's `before` (engine.effect) and that must match live AWS.
LIVE_TAG_KEYS: tuple[str, ...] = ("env", "group", "role")


def live_tags_agree(change: Change, live: Any) -> bool:
    """True only if `live` is a str->str tag map whose env, group and role equal the plan's.

    A key absent on both sides agrees; absent on one side only does not. Any other spelling of a
    protected key (engine.tagkeys) on the live resource does not agree."""
    if type(live) is not dict or not all(type(k) is str and type(v) is str for k, v in live.items()):
        return False
    # A second spelling of a protected key (`Env` beside `env`) is drift too: IAM matches
    # aws:ResourceTag keys without regard to case, so ABAC may read the other one (A310, A311).
    if any(k != p for p, keys in tagkeys.spellings(live).items() for k in keys):
        return False
    return all(live.get(k) == getattr(change, k) for k in LIVE_TAG_KEYS)


def mandatory_for(change: Change) -> Optional[tuple[str, ...]]:
    """Mandatory lookups for one change; None for an unknown action (caller fails closed)."""
    needed = MANDATORY.get(change.action) if isinstance(change.action, Action) else None
    if needed is None:
        return None
    if change.type in STATELESS_TYPES:
        needed = tuple(n for n in needed if n != "backup")
    return needed


THROTTLE_CODES = frozenset({"Throttling", "ThrottlingException", "TooManyRequestsException"})
_LAMBDA_ARN = re.compile(r"arn:aws:lambda:us-east-1:[0-9]{12}:function:[A-Za-z0-9_-]{1,64}")
_DAY = dt.timedelta(days=1)
_USAGE_DAYS = 7
_USAGE_MAX_AGE = dt.timedelta(minutes=5)


class QualifierStatus(str, Enum):
    NOT_REQUIRED = "not-required"
    UNKNOWN = "unknown"
    SATISFIED = "satisfied"
    CONTRADICTED = "contradicted"


def _requires_usage(claim: Claim) -> bool:
    return (type(claim.qualifiers) is tuple and len(claim.qualifiers) == 1
            and claim.qualifiers[0] is Qualifier.LAMBDA_IDLE_7D
            and claim.describing_words == ())


def _is_utc(value: object) -> bool:
    return type(value) is dt.datetime and value.utcoffset() == dt.timedelta(0)


def _usage_target(change: Change) -> bool:
    return (type(change.action) is Action and change.action in (Action.DELETE, Action.UPDATE)
            and type(change.type) is str and change.type == "aws_lambda_function" and type(change.arn) is str
            and _LAMBDA_ARN.fullmatch(change.arn) is not None)


def qualifier_status(claim: Claim, change: Change, lookups: LookupResults,
                     plan_hash: str, now: Optional[dt.datetime]) -> QualifierStatus:
    """The qualifier is satisfied only by fresh, complete, plan- and target-bound evidence."""
    if claim.qualifiers == () and claim.describing_words == ():
        return QualifierStatus.NOT_REQUIRED
    if (not _requires_usage(claim) or not _usage_target(change) or not _is_utc(now)
            or type(plan_hash) is not str or not plan_hash or lookups.plan_hash != plan_hash):
        return QualifierStatus.UNKNOWN
    evidence = lookups.usage.get(change.address)
    if (type(evidence) is not UsageEvidence or evidence.qualifier is not Qualifier.LAMBDA_IDLE_7D
            or type(evidence.plan_hash) is not str or evidence.plan_hash != plan_hash
            or type(evidence.arn) is not str or evidence.arn != change.arn
            or not all(_is_utc(t) for t in (evidence.window_start, evidence.window_end, evidence.collected_at))
            or not (evidence.window_end <= evidence.collected_at <= now)
            or now - evidence.window_end > _USAGE_MAX_AGE
            or evidence.window_end - evidence.window_start != _USAGE_DAYS * _DAY
            or type(evidence.daily_counts) is not tuple or len(evidence.daily_counts) != _USAGE_DAYS):
        return QualifierStatus.UNKNOWN
    for i, point in enumerate(evidence.daily_counts):
        if (type(point) is not tuple or len(point) != 2 or not _is_utc(point[0])
                or point[0] != evidence.window_start + i * _DAY
                or type(point[1]) is not int or point[1] < 0):
            return QualifierStatus.UNKNOWN
    if any(count > 0 for _, count in evidence.daily_counts):
        return QualifierStatus.CONTRADICTED
    return QualifierStatus.SATISFIED


def is_throttled(exc: BaseException) -> bool:
    return isinstance(exc, ClientError) and exc.response.get("Error", {}).get("Code") in THROTTLE_CODES


@runtime_checkable
class Estate(Protocol):
    """Read-only view of the live estate."""

    def count_group(self, group: str, rtype: Optional[str] = None) -> int: ...
    def min_capacity(self, group: str) -> Optional[int]: ...
    def dependents(self, arn: str) -> tuple[str, ...]: ...
    def backup_for(self, change: Change) -> Optional[BackupStatus]: ...
    def usage_last_days(self, arn: str, days: int) -> int: ...
    def usage_evidence(self, plan_hash: str, arn: str, start: dt.datetime,
                       end: dt.datetime) -> Optional[UsageEvidence]: ...
    def live_tags(self, change: Change) -> Optional[dict[str, str]]: ...


# ---------------------------------------------------------------- orchestration
def run_mandatory(effect: EffectSet, estate: Estate, *, claim: Optional[Claim] = None,
                  now: Optional[dt.datetime] = None) -> LookupResults:
    capacities: dict[str, GroupCapacity] = {}
    dependents: dict[str, tuple[str, ...]] = {}
    backups: dict[str, BackupStatus] = {}
    usage: dict[str, UsageEvidence] = {}
    missing: set[str] = set()
    group_cache: dict[tuple[str, str], Optional[GroupCapacity]] = {}

    def capacity(group: Optional[str], rtype: str) -> Optional[GroupCapacity]:
        if not group or not isinstance(group, str):
            return None
        key = (group, rtype)
        if key not in group_cache:
            try:
                count = estate.count_group(group, rtype)
                floor = estate.min_capacity(group)
                group_cache[key] = (
                    None if count is None or floor is None else GroupCapacity(group, int(count), int(floor))
                )
            except Exception:  # noqa: BLE001 - fail closed on anything, incl. throttling
                group_cache[key] = None
        return group_cache[key]

    for ch in sorted(effect.changes, key=lambda c: c.address):
        needed = mandatory_for(ch)
        if needed is None:  # unknown action kind: fail closed
            missing.add(f"action:{ch.address}")
            continue
        for name in needed:
            key = f"{name}:{ch.address}"
            try:
                if name == "capacity":
                    cap = capacity(ch.group, ch.type)
                    if cap is None:
                        missing.add(key)
                    else:
                        prev = capacities.get(cap.group)
                        # one group, several types: keep the strictest view (fewest live, highest floor)
                        if prev is not None:
                            cap = GroupCapacity(cap.group, min(prev.current, cap.current),
                                                max(prev.min_capacity, cap.min_capacity))
                        capacities[cap.group] = cap
                elif name == "dependents":
                    deps = estate.dependents(ch.arn) if ch.arn else None
                    if deps is None:
                        missing.add(key)
                    else:
                        dependents[ch.address] = tuple(sorted(deps))
                elif name == "backup":
                    b = estate.backup_for(ch)
                    if b is None:
                        missing.add(key)
                    else:
                        backups[ch.address] = b
            except Exception:  # noqa: BLE001
                missing.add(key)
        if ch.action is not Action.CREATE:  # the drift check; a create has no live resource yet
            key = f"live_tags:{ch.address}"
            try:
                live = estate.live_tags(ch) if isinstance(ch.arn, str) and ch.arn else None
                if not live_tags_agree(ch, live):
                    missing.add(key)
            except Exception:  # noqa: BLE001 - fail closed, incl. throttling
                missing.add(key)
        try:
            if isinstance(claim, Claim) and _requires_usage(claim) and _is_utc(now) and _usage_target(ch):
                evidence = estate.usage_evidence(effect.plan_hash, ch.arn, now - _USAGE_DAYS * _DAY, now)
                if evidence is not None:
                    usage[ch.address] = evidence
        except Exception:  # noqa: BLE001 - checked as absent by the comparator
            pass

    return LookupResults(
        capacities=dict(sorted(capacities.items())),
        dependents=dict(sorted(dependents.items())),
        backups=dict(sorted(backups.items())),
        missing=tuple(sorted(missing)),
        plan_hash=effect.plan_hash if isinstance(effect.plan_hash, str) else "",
        usage=usage,
    )


# ---------------------------------------------------------------- in-memory estate
class FakeEstate:
    """In-memory Estate for tests and sandbox replays.

    spec keys (all optional):
      groups:     {group: {"count": int, "min_capacity": int|None}}
      dependents: {arn: [arn, ...]}
      backups:    {change address: BackupStatus}
      usage:      {arn: int}
      usage_evidence: {arn: UsageEvidence}
      live_tags:  {arn: {tag: value} | None}  the target's live tags; an ARN not listed is in sync
                  with the plan (its env, group and role as the plan says); None = not found
      errors:     {(method_name, key): Exception}  raised when that call is made
    """

    def __init__(self, spec: Optional[dict[str, Any]] = None) -> None:
        spec = spec or {}
        self._groups = spec.get("groups", {})
        self._deps = spec.get("dependents", {})
        self._backups = spec.get("backups", {})
        self._usage = spec.get("usage", {})
        self._usage_evidence = spec.get("usage_evidence", {})
        self._errors = spec.get("errors", {})
        self._live_tags = spec.get("live_tags", {})

    def _maybe_raise(self, method: str, key: str) -> None:
        exc = self._errors.get((method, key))
        if exc is not None:
            raise exc

    def count_group(self, group: str, rtype: Optional[str] = None) -> int:
        self._maybe_raise("count_group", group)
        return int(self._groups.get(group, {}).get("count", 0))

    def min_capacity(self, group: str) -> Optional[int]:
        self._maybe_raise("min_capacity", group)
        v = self._groups.get(group, {}).get("min_capacity")
        return None if v is None else int(v)

    def dependents(self, arn: str) -> tuple[str, ...]:
        self._maybe_raise("dependents", arn)
        return tuple(sorted(self._deps.get(arn, ())))

    def backup_for(self, change: Change) -> Optional[BackupStatus]:
        self._maybe_raise("backup_for", change.address)
        return self._backups.get(change.address)

    def usage_last_days(self, arn: str, days: int) -> int:
        self._maybe_raise("usage_last_days", arn)
        return int(self._usage[arn])

    def usage_evidence(self, plan_hash: str, arn: str, start: dt.datetime,
                       end: dt.datetime) -> Optional[UsageEvidence]:
        self._maybe_raise("usage_evidence", arn)
        return self._usage_evidence.get(arn)

    def live_tags(self, change: Change) -> Optional[dict[str, str]]:
        self._maybe_raise("live_tags", change.arn)
        if change.arn in self._live_tags:
            tags = self._live_tags[change.arn]
            return None if tags is None else dict(tags)
        return {k: getattr(change, k) for k in LIVE_TAG_KEYS if getattr(change, k) is not None}


# ---------------------------------------------------------------- real estate
class Boto3Estate:
    """Estate over live AWS. Clients are passed in (never created here); read-only calls only.

    clients: tagging (resourcegroupstaggingapi), lambda_, s3, dynamodb, cloudwatch, dynamodbstreams.
    Backup semantics:
      S3 bucket: versioning Enabled => backup exists, and it shares fate (versions live in the
        target bucket; backup bucket == target bucket).
      DynamoDB table: PITR enabled => backup exists, shares_fate False. Verified against the
        DynamoDB developer guide (PointInTimeRecovery_Howitworks, checked 2026-11-22): deleting a
        table with PITR enabled makes a "system backup" ($DeletedTableBackup) kept 35 days, from
        which the deleted table can be restored. It is a single snapshot taken just before deletion.
      Other types: None (unknown -> UNKNOWN downstream).
    """

    def __init__(self, *, tagging: Any, lambda_: Any, s3: Any, dynamodb: Any, cloudwatch: Any,
                 dynamodbstreams: Any,
                 now: Callable[[], dt.datetime] = lambda: dt.datetime.now(dt.timezone.utc)) -> None:
        self._tagging, self._lambda, self._s3 = tagging, lambda_, s3
        self._ddb, self._cw, self._now = dynamodb, cloudwatch, now
        self._streams = dynamodbstreams

    def _resources(self, key: str, value: str, type_filter: Optional[str] = None) -> list[dict[str, Any]]:
        kw: dict[str, Any] = {"TagFilters": [{"Key": key, "Values": [value]}]}
        if type_filter is not None:
            kw["ResourceTypeFilters"] = [type_filter]
        pages = self._tagging.get_paginator("get_resources").paginate(**kw)
        return [r for page in pages for r in page["ResourceTagMappingList"]]

    def live_tags(self, change: Change) -> Optional[dict[str, str]]:
        """The target's current tags by exact ARN, or None if the tagging API does not return it.

        GetResources with ResourceARNList (1-100 ARNs; not combinable with TagFilters,
        ResourceTypeFilters or pagination; a missing ARN is simply not in the reply, and untagged
        resources are not returned). Anything but exactly one entry for this ARN is None."""
        arn = change.arn
        if not isinstance(arn, str) or not arn:
            return None
        found = self._tagging.get_resources(ResourceARNList=[arn]).get("ResourceTagMappingList", [])
        if len(found) != 1 or found[0].get("ResourceARN") != arn:
            return None
        tags: dict[str, str] = {}
        for t in found[0].get("Tags", []):
            if t["Key"] in tags:
                return None
            tags[t["Key"]] = t["Value"]
        return tags

    def count_group(self, group: str, rtype: Optional[str] = None) -> int:
        """Live members of a group. With rtype, only resources of that type are counted; a type
        with no known tagging filter raises (-> missing -> UNKNOWN) rather than over-count."""
        if rtype is None:
            return len(self._resources("group", group))
        if rtype not in TAGGING_TYPE_FILTER:
            raise ValueError(f"no tagging type filter for {rtype}")
        return len(self._resources("group", group, TAGGING_TYPE_FILTER[rtype]))

    def min_capacity(self, group: str) -> Optional[int]:
        floors = []
        for r in self._resources("group", group):
            for t in r.get("Tags", []):
                if t["Key"] == "min_capacity":
                    try:
                        floors.append(int(t["Value"]))
                    except ValueError:
                        pass  # malformed tag is ignored; no valid tag at all -> None
        return max(floors) if floors else None  # strictest floor wins

    def dependents(self, arn: str) -> tuple[str, ...]:
        found: set[str] = set()
        is_table = arn.startswith("arn:aws:dynamodb:") and ":table/" in arn and "/stream/" not in arn
        if ":function:" in arn and arn.startswith("arn:aws:lambda"):
            self._mappings({"FunctionName": arn}, "EventSourceArn", found)  # what feeds this function
        elif not is_table:
            # Lambda rejects a table ARN here (InvalidParameterValueException, seen live 2026-11-29 UTC);
            # tables are covered below through their stream ARNs.
            self._mappings({"EventSourceArn": arn}, "FunctionArn", found)  # functions consuming this source
        if is_table:
            # Lambda mappings on DynamoDB are keyed by the STREAM ARN, never the table ARN, and a
            # table can also feed Kinesis Data Streams. Any failure here propagates -> missing.
            table = arn.split(":table/", 1)[1].split("/", 1)[0]
            desc = self._ddb.describe_table(TableName=table)["Table"]
            streams = set(self._table_streams(table))  # every stream, older ones included
            if desc.get("LatestStreamArn"):
                streams.add(desc["LatestStreamArn"])
            for stream in sorted(streams):
                self._mappings({"EventSourceArn": stream}, "FunctionArn", found)
            kin = self._ddb.describe_kinesis_streaming_destination(TableName=table)
            for d in kin.get("KinesisDataStreamDestinations", []):
                if d.get("DestinationStatus") != "DISABLED" and d.get("StreamArn"):
                    found.add(d["StreamArn"])  # the stream itself depends on the table
        for r in self._resources("depends_on", arn):
            found.add(r["ResourceARN"])
        return tuple(sorted(found))

    _MAX_STREAM_PAGES = 100

    def _table_streams(self, table: str) -> list[str]:
        """dynamodbstreams ListStreams(TableName) has no paginator: follow LastEvaluatedStreamArn.
        A repeated token or too many pages raises (-> missing -> UNKNOWN), never a partial list."""
        out: list[str] = []
        kw: dict[str, Any] = {"TableName": table}
        seen: set[str] = set()
        for _ in range(self._MAX_STREAM_PAGES):
            resp = self._streams.list_streams(**kw)
            out += [x["StreamArn"] for x in resp.get("Streams", []) if x.get("StreamArn")]
            last = resp.get("LastEvaluatedStreamArn")
            if not last:
                return out
            if last in seen:
                raise RuntimeError("ListStreams paging token repeated")
            seen.add(last)
            kw["ExclusiveStartStreamArn"] = last
        raise RuntimeError("ListStreams exceeded page limit")

    def _mappings(self, kw: dict[str, Any], field: str, found: set[str]) -> None:
        for page in self._lambda.get_paginator("list_event_source_mappings").paginate(**kw):
            for m in page["EventSourceMappings"]:
                if m.get(field):
                    found.add(m[field])

    def backup_for(self, change: Change) -> Optional[BackupStatus]:
        if not change.name:
            return None
        if change.type == "aws_s3_bucket":
            status = self._s3.get_bucket_versioning(Bucket=change.name).get("Status")
            on = status == "Enabled"
            return BackupStatus(change.address, on, on)
        if change.type == "aws_dynamodb_table":
            d = self._ddb.describe_continuous_backups(TableName=change.name)["ContinuousBackupsDescription"]
            pitr = d.get("PointInTimeRecoveryDescription", {}).get("PointInTimeRecoveryStatus")
            return BackupStatus(change.address, pitr == "ENABLED", False)
        return None

    def usage_last_days(self, arn: str, days: int) -> int:
        """Diagnostic total over complete UTC days. The caller's account remains unverified."""
        if not _LAMBDA_ARN.fullmatch(arn) or type(days) is not int or days < 1:
            raise ValueError("invalid Lambda usage target or window")
        now = self._now()
        if not _is_utc(now):
            raise ValueError("usage clock must be UTC")
        end = now.replace(hour=0, minute=0, second=0, microsecond=0)
        start = end - days * _DAY
        resp = self._cw.get_metric_statistics(
            Namespace="AWS/Lambda", MetricName="Invocations",
            Dimensions=[{"Name": "FunctionName", "Value": arn.rsplit(":", 1)[1]}],
            StartTime=start, EndTime=end,
            Period=86400, Statistics=["Sum"])
        datapoints = resp["Datapoints"]
        if not datapoints:
            raise ValueError("no invocation datapoints")
        if (len(datapoints) != days
                or {p["Timestamp"] for p in datapoints} != {start + i * _DAY for i in range(days)}):
            raise ValueError("incomplete invocation datapoints")
        sums = [p["Sum"] for p in datapoints]
        if any(type(n) not in (int, float) or not math.isfinite(n) or n < 0 or int(n) != n for n in sums):
            raise ValueError("invalid invocation count")
        return sum(int(n) for n in sums)

    def usage_evidence(self, plan_hash: str, arn: str, start: dt.datetime,
                       end: dt.datetime) -> Optional[UsageEvidence]:
        # The current CloudWatch adapter cannot establish the account or complete daily coverage.
        return None
