"""WP4 mandatory lookups. No AWS calls: Boto3Estate is driven by botocore Stubber."""
from __future__ import annotations

import datetime as dt

import boto3
import pytest
from botocore.exceptions import ClientError
from botocore.stub import Stubber

from engine.lookups import (
    MANDATORY, STATELESS_TYPES, Boto3Estate, FakeEstate, mandatory_for, run_mandatory,
)
from engine.types import (
    Action, BackupStatus, Change, EffectSet, GroupCapacity, LookupResults,
)

NOW = dt.datetime(2026, 11, 22, 12, 0, tzinfo=dt.timezone.utc)
MIDNIGHT = NOW.replace(hour=0)
FN_ARN = "arn:aws:lambda:us-east-1:111122223333:function:w-07"
Q_ARN = "arn:aws:sqs:us-east-1:111122223333:q"


def chg(addr="aws_lambda_function.w[\"07\"]", action=Action.DELETE, type_="aws_lambda_function",
        group="workers", arn=FN_ARN, name="w-07", reversible=True):
    return Change(address=addr, type=type_, action=action, env="sandbox", group=group,
                  role="primary", arn=arn, name=name, reversible=reversible)


def effect(*changes):
    return EffectSet(plan_hash="h", changes=tuple(changes))


def throttle():
    return ClientError({"Error": {"Code": "ThrottlingException", "Message": "slow"}}, "GetResources")


# ---------- table ----------
def test_mandatory_table():
    assert MANDATORY[Action.DELETE] == ("capacity", "dependents", "backup")
    assert MANDATORY[Action.REPLACE] == ("capacity", "dependents", "backup")
    assert MANDATORY[Action.UPDATE] == ("capacity", "dependents")
    assert MANDATORY[Action.CREATE] == ()


# ---------- run_mandatory with FakeEstate ----------
def fake(**kw):
    base = {
        "groups": {"workers": {"count": 12, "min_capacity": 3}},
        "dependents": {FN_ARN: [Q_ARN, "arn:aws:a"]},
        "backups": {"aws_lambda_function.w[\"07\"]": BackupStatus("x", True, False)},
        "usage": {FN_ARN: 0},
    }
    base.update(kw)
    return FakeEstate(base)


def test_mandatory_is_type_aware_stateless_skips_backup_only():
    assert STATELESS_TYPES == frozenset({"aws_lambda_function"})
    assert mandatory_for(chg()) == ("capacity", "dependents")
    assert mandatory_for(chg(action=Action.REPLACE)) == ("capacity", "dependents")
    for t in ("aws_dynamodb_table", "aws_s3_bucket", "aws_db_instance", "aws_rds_cluster",
              "aws_something_new"):
        assert mandatory_for(chg(type_=t)) == ("capacity", "dependents", "backup"), t
        assert mandatory_for(chg(type_=t, action=Action.REPLACE)) == ("capacity", "dependents", "backup")
    assert mandatory_for(chg(action="delete")) is None  # not an Action: fail closed


def test_happy_path_delete():
    r = run_mandatory(effect(chg()), fake())
    assert isinstance(r, LookupResults)
    assert r.capacities == {"workers": GroupCapacity("workers", 12, 3)}
    assert r.dependents == {'aws_lambda_function.w["07"]': ("arn:aws:a", Q_ARN)}  # sorted
    assert r.backups == {}  # stateless: no backup lookup
    assert r.missing == ()


def test_happy_path_stateful_delete_runs_backup():
    c = chg(type_="aws_dynamodb_table", reversible=False)
    r = run_mandatory(effect(c), fake())
    assert r.backups[c.address].exists is True
    assert r.missing == ()


def test_stateless_backup_error_not_consulted():
    r = run_mandatory(effect(chg()), fake(errors={("backup_for", chg().address): RuntimeError("x")}))
    assert r.missing == ()


def test_string_action_is_missing():
    r = run_mandatory(effect(chg(action="delete")), fake())
    assert r.missing == ('action:aws_lambda_function.w["07"]',)


def test_update_runs_no_backup_and_create_runs_nothing():
    upd = chg(addr="u", action=Action.UPDATE)
    crt = chg(addr="c", action=Action.CREATE, arn=None, group="newg")
    r = run_mandatory(effect(upd, crt), fake())
    assert r.backups == {}
    assert "newg" not in r.capacities
    assert set(r.dependents) == {"u"}
    assert r.missing == ()


def test_throttled_lookup_lands_in_missing_and_never_raises():
    est = fake(errors={("count_group", "workers"): throttle()})
    r = run_mandatory(effect(chg()), est)
    assert "capacity:aws_lambda_function.w[\"07\"]" in r.missing
    assert r.capacities == {}
    assert r.dependents  # other lookups still ran


@pytest.mark.parametrize("code", ["Throttling", "ThrottlingException", "TooManyRequestsException"])
def test_all_throttle_codes(code):
    exc = ClientError({"Error": {"Code": code, "Message": "x"}}, "Op")
    r = run_mandatory(effect(chg()), fake(errors={("dependents", FN_ARN): exc}))
    assert r.missing == ('dependents:aws_lambda_function.w["07"]',)


def test_arbitrary_exception_is_missing():
    c = chg(type_="aws_s3_bucket")
    r = run_mandatory(effect(c), fake(errors={("backup_for", c.address): RuntimeError("boom")}))
    assert r.missing == ('backup:aws_lambda_function.w["07"]',)


def test_none_backup_missing_for_irreversible_delete():
    c = chg(type_="aws_dynamodb_table", reversible=False)
    r = run_mandatory(effect(c), fake(backups={}))
    assert 'backup:aws_lambda_function.w["07"]' in r.missing
    assert r.backups == {}


def test_missing_min_capacity_or_group_is_missing():
    r = run_mandatory(effect(chg()), fake(groups={"workers": {"count": 3, "min_capacity": None}}))
    assert r.missing == ('capacity:aws_lambda_function.w["07"]',)
    r = run_mandatory(effect(chg(group=None)), fake())
    assert r.missing == ('capacity:aws_lambda_function.w["07"]',)


def test_missing_arn_is_missing_dependents():
    r = run_mandatory(effect(chg(arn=None)), fake())
    # no ARN: neither the dependents nor the live tags can be read by it
    assert r.missing == ('dependents:aws_lambda_function.w["07"]', 'live_tags:aws_lambda_function.w["07"]')


def test_deterministic_ordering():
    a = chg(addr="b.x"); b = chg(addr="a.x")
    r1 = run_mandatory(effect(a, b), fake(errors={("dependents", FN_ARN): throttle()}))
    r2 = run_mandatory(effect(b, a), fake(errors={("dependents", FN_ARN): throttle()}))
    assert r1 == r2
    assert list(r1.missing) == sorted(r1.missing)
    assert list(r1.dependents) == sorted(r1.dependents)


def test_fake_usage():
    assert fake().usage_last_days(FN_ARN, 7) == 0


# ---------- Boto3Estate with Stubber ----------
def mk(service):
    return boto3.client(service, region_name="us-east-1",
                        aws_access_key_id="x", aws_secret_access_key="y")


@pytest.fixture
def stubs():
    names = {"tagging": "resourcegroupstaggingapi", "lambda_": "lambda", "s3": "s3",
             "dynamodb": "dynamodb", "cloudwatch": "cloudwatch", "dynamodbstreams": "dynamodbstreams"}
    clients = {k: mk(v) for k, v in names.items()}
    st = {k: Stubber(c) for k, c in clients.items()}
    for s in st.values():
        s.activate()
    est = Boto3Estate(now=lambda: NOW, **clients)
    yield est, st, clients
    for s in st.values():
        s.deactivate()


def res(arn, **tags):
    return {"ResourceARN": arn, "Tags": [{"Key": k, "Value": v} for k, v in tags.items()]}


def test_count_group_paginates(stubs):
    est, st, _ = stubs
    f = {"TagFilters": [{"Key": "group", "Values": ["workers"]}]}
    st["tagging"].add_response("get_resources", {"PaginationToken": "t",
        "ResourceTagMappingList": [res("a1"), res("a2")]}, f)
    st["tagging"].add_response("get_resources", {"PaginationToken": "",
        "ResourceTagMappingList": [res("a3")]}, {**f, "PaginationToken": "t"})
    assert est.count_group("workers") == 3
    st["tagging"].assert_no_pending_responses()


def test_count_group_filters_by_type(stubs):
    est, st, _ = stubs
    f = {"TagFilters": [{"Key": "group", "Values": ["workers"]}],
         "ResourceTypeFilters": ["lambda:function"]}
    st["tagging"].add_response("get_resources", {"PaginationToken": "",
        "ResourceTagMappingList": [res("a1"), res("a2")]}, f)
    assert est.count_group("workers", "aws_lambda_function") == 2
    st["tagging"].assert_no_pending_responses()
    with pytest.raises(ValueError):
        est.count_group("workers", "aws_unknown_thing")  # never over-count: -> missing


def test_min_capacity_from_tag(stubs):
    est, st, _ = stubs
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": [
        res("a1", group="workers", min_capacity="3"), res("a2", group="workers", min_capacity="5")]})
    assert est.min_capacity("workers") == 5  # strictest wins


def test_min_capacity_none_when_untagged_or_bad(stubs):
    est, st, _ = stubs
    st["tagging"].add_response("get_resources", {"PaginationToken": "",
        "ResourceTagMappingList": [res("a1", group="workers")]})
    assert est.min_capacity("workers") is None
    st["tagging"].add_response("get_resources", {"PaginationToken": "",
        "ResourceTagMappingList": [res("a1", min_capacity="lots")]})
    assert est.min_capacity("workers") is None


def test_dependents_function_arn(stubs):
    est, st, _ = stubs
    st["lambda_"].add_response("list_event_source_mappings", {"EventSourceMappings": [
        {"EventSourceArn": Q_ARN, "FunctionArn": FN_ARN}]}, {"FunctionName": FN_ARN})
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": [
        res("arn:aws:s3:::dep")]}, {"TagFilters": [{"Key": "depends_on", "Values": [FN_ARN]}]})
    assert est.dependents(FN_ARN) == ("arn:aws:s3:::dep", Q_ARN)


def test_dependents_event_source_arn(stubs):
    est, st, _ = stubs
    st["lambda_"].add_response("list_event_source_mappings", {"EventSourceMappings": [
        {"FunctionArn": FN_ARN}]}, {"EventSourceArn": Q_ARN})
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": []})
    assert est.dependents(Q_ARN) == (FN_ARN,)


TBL_ARN = "arn:aws:dynamodb:us-east-1:111122223333:table/orders"
STREAM_ARN = TBL_ARN + "/stream/2026-11-01T00:00:00.000"
KIN_ARN = "arn:aws:kinesis:us-east-1:111122223333:stream/orders-cdc"


def _table_desc(stream=True):
    t = {"TableName": "orders", "TableArn": TBL_ARN}
    if stream:
        t["LatestStreamArn"] = STREAM_ARN
    return {"Table": t}


def test_dependents_dynamodb_table_finds_stream_consumer_and_kinesis_destination(stubs):
    est, st, _ = stubs
    # no mapping call on the table ARN itself: Lambda rejects it (mappings are keyed by STREAM ARN)
    st["dynamodb"].add_response("describe_table", _table_desc(), {"TableName": "orders"})
    st["dynamodbstreams"].add_response("list_streams", {"Streams": [
        {"StreamArn": STREAM_ARN, "TableName": "orders", "StreamLabel": "l"}]}, {"TableName": "orders"})
    st["lambda_"].add_response("list_event_source_mappings", {"EventSourceMappings": [
        {"FunctionArn": FN_ARN}]}, {"EventSourceArn": STREAM_ARN})
    st["dynamodb"].add_response("describe_kinesis_streaming_destination", {
        "TableName": "orders", "KinesisDataStreamDestinations": [
            {"StreamArn": KIN_ARN, "DestinationStatus": "ACTIVE"},
            {"StreamArn": KIN_ARN + "-old", "DestinationStatus": "DISABLED"}]},
        {"TableName": "orders"})
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": []})
    assert est.dependents(TBL_ARN) == tuple(sorted((KIN_ARN, FN_ARN)))
    for s_ in st.values():
        s_.assert_no_pending_responses()


OLD1 = TBL_ARN + "/stream/2026-10-01T00:00:00.000"
OLD2 = TBL_ARN + "/stream/2026-10-15T00:00:00.000"
FN2 = "arn:aws:lambda:us-east-1:111122223333:function:old-consumer"


def test_dependents_dynamodb_checks_every_stream_not_only_latest(stubs):
    est, st, _ = stubs
    st["dynamodb"].add_response("describe_table", _table_desc(stream=False), {"TableName": "orders"})
    # two pages; the consumer sits on an OLDER stream, and the table has no latest stream now
    st["dynamodbstreams"].add_response("list_streams", {"Streams": [
        {"StreamArn": OLD1, "TableName": "orders", "StreamLabel": "a"}], "LastEvaluatedStreamArn": OLD1},
        {"TableName": "orders"})
    st["dynamodbstreams"].add_response("list_streams", {"Streams": [
        {"StreamArn": OLD2, "TableName": "orders", "StreamLabel": "b"}]},
        {"TableName": "orders", "ExclusiveStartStreamArn": OLD1})
    st["lambda_"].add_response("list_event_source_mappings", {"EventSourceMappings": []},
                               {"EventSourceArn": OLD1})
    st["lambda_"].add_response("list_event_source_mappings", {"EventSourceMappings": [
        {"FunctionArn": FN2}]}, {"EventSourceArn": OLD2})
    st["dynamodb"].add_response("describe_kinesis_streaming_destination", {
        "TableName": "orders", "KinesisDataStreamDestinations": []}, {"TableName": "orders"})
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": []})
    assert est.dependents(TBL_ARN) == (FN2,)
    for s_ in st.values():
        s_.assert_no_pending_responses()


def test_dependents_list_streams_failure_or_loop_is_missing(stubs):
    est, st, _ = stubs
    c = Change(address="aws_dynamodb_table.orders", type="aws_dynamodb_table", action=Action.DELETE,
               env="prod", group="g", role=None, arn=TBL_ARN, name="orders", reversible=False)
    st["dynamodb"].add_response("describe_table", _table_desc())
    st["dynamodbstreams"].add_client_error("list_streams", service_error_code="LimitExceededException")
    with pytest.raises(ClientError):
        est.dependents(TBL_ARN)
    # a paging token that repeats must not loop forever and must not pass silently
    st["dynamodb"].add_response("describe_table", _table_desc())
    for _ in range(2):
        st["dynamodbstreams"].add_response("list_streams", {"Streams": [], "LastEvaluatedStreamArn": OLD1})
    with pytest.raises(RuntimeError):
        est.dependents(TBL_ARN)


def test_dependents_dynamodb_table_never_lists_mappings_by_table_arn(stubs):
    """Live finding 2026-11-29 (dogfood 15): real Lambda rejects ListEventSourceMappings with a
    table ARN (InvalidParameterValueException), which made every live table update UNKNOWN."""
    est, st, _ = stubs
    st["lambda_"].add_client_error("list_event_source_mappings",
                                   service_error_code="InvalidParameterValueException",
                                   expected_params={"EventSourceArn": TBL_ARN})
    st["dynamodb"].add_response("describe_table", _table_desc(stream=False), {"TableName": "orders"})
    st["dynamodbstreams"].add_response("list_streams", {"Streams": []}, {"TableName": "orders"})
    st["dynamodb"].add_response("describe_kinesis_streaming_destination", {
        "TableName": "orders", "KinesisDataStreamDestinations": []}, {"TableName": "orders"})
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": []})
    assert est.dependents(TBL_ARN) == ()
    for name in ("dynamodb", "dynamodbstreams", "tagging"):
        st[name].assert_no_pending_responses()


def test_boto3_estate_requires_streams_client():
    with pytest.raises(TypeError):
        Boto3Estate(tagging=None, lambda_=None, s3=None, dynamodb=None, cloudwatch=None)


def test_dependents_dynamodb_stream_lookup_failure_is_missing(stubs):
    est, st, _ = stubs
    c = Change(address="aws_dynamodb_table.orders", type="aws_dynamodb_table", action=Action.DELETE,
               env="prod", group="g", role=None, arn=TBL_ARN, name="orders", reversible=False)
    # call order in run_mandatory: capacity (count, floor), dependents, backup
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": [
        res("x")]}, {"TagFilters": [{"Key": "group", "Values": ["g"]}], "ResourceTypeFilters": ["dynamodb:table"]})
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": [
        res("x", min_capacity="0")]}, {"TagFilters": [{"Key": "group", "Values": ["g"]}]})
    st["dynamodb"].add_client_error("describe_table", service_error_code="ThrottlingException",
                                    expected_params={"TableName": "orders"})
    st["dynamodb"].add_response("describe_continuous_backups", {"ContinuousBackupsDescription": {
        "ContinuousBackupsStatus": "ENABLED",
        "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "ENABLED"}}})
    st["tagging"].add_response("get_resources", {"ResourceTagMappingList": [res(TBL_ARN, env="prod", group="g")]},
                               {"ResourceARNList": [TBL_ARN]})  # live tags, last
    r = run_mandatory(effect(c), est)
    assert r.missing == ("dependents:aws_dynamodb_table.orders",)
    assert r.capacities["g"].current == 1 and r.backups[c.address].exists
    for s_ in st.values():
        s_.assert_no_pending_responses()


# ---------- live tags (drift: attacks A416, FAILURES.md 2026-11-30) ----------
LIVE = 'live_tags:aws_lambda_function.w["07"]'


def test_live_tags_in_sync_by_default_and_every_drift_is_missing():
    assert run_mandatory(effect(chg()), fake()).missing == ()
    for live in ({"env": "prod", "group": "workers", "role": "primary"},
                 {"env": "sandbox", "group": "other", "role": "primary"},
                 {"env": "sandbox", "group": "workers", "role": "replica"},
                 {"env": "sandbox", "group": "workers"},  # role tag gone live
                 {"env": "sandbox", "group": "workers", "role": "primary ", "x": "y"},
                 {"env": "sandbox", "group": "workers", "role": 1},  # not a str tag map
                 None):  # not found live
        r = run_mandatory(effect(chg()), fake(live_tags={FN_ARN: live}))
        assert r.missing == (LIVE,), live
    extra = {"env": "sandbox", "group": "workers", "role": "primary", "owner": "z", "min_capacity": "3"}
    assert run_mandatory(effect(chg()), fake(live_tags={FN_ARN: extra})).missing == ()


def test_live_tags_with_a_second_spelling_of_a_protected_key_are_missing():
    """Review 2026-11-30: drift that adds `Env=prod` beside `env=sandbox` (A310 shape, done outside
    Terraform) must not read as in sync: IAM matches aws:ResourceTag keys without regard to case."""
    base = {"env": "sandbox", "group": "workers", "role": "primary"}
    for extra in ({"Env": "prod"}, {"GROUP": "payments"}, {"role ": "replica"}, {"Min_Capacity": "0"}):
        r = run_mandatory(effect(chg()), fake(live_tags={FN_ARN: {**base, **extra}}))
        assert r.missing == (LIVE,), extra


def test_live_tags_absent_on_both_sides_agree():
    c = Change(address="a.x", type="aws_lambda_function", action=Action.DELETE, env="sandbox", group="workers",
               role=None, arn=FN_ARN, name="w-07", reversible=True)
    assert run_mandatory(effect(c), fake(live_tags={FN_ARN: {"env": "sandbox", "group": "workers"}})).missing == ()
    r = run_mandatory(effect(c), fake(live_tags={FN_ARN: {"env": "sandbox", "group": "workers", "role": "w"}}))
    assert r.missing == ("live_tags:a.x",)


def test_live_tags_error_is_missing_and_update_is_checked_and_create_is_not():
    r = run_mandatory(effect(chg()), fake(errors={("live_tags", FN_ARN): throttle()}))
    assert r.missing == (LIVE,)
    drift = fake(live_tags={FN_ARN: {"env": "prod", "group": "workers", "role": "primary"}})
    assert run_mandatory(effect(chg(action=Action.UPDATE)), drift).missing == (LIVE,)
    assert run_mandatory(effect(chg(action=Action.REPLACE)), drift).missing[-1] == LIVE
    assert run_mandatory(effect(chg(action=Action.CREATE, arn=None)), drift).missing == ()


def test_live_tags_drift_makes_the_verdict_unknown():
    from engine.comparator import decide
    from engine.types import Claim
    claim = Claim(ticket_hash="t" * 64, kind=Action.DELETE, type="aws_lambda_function", selector="workers",
                  max_count=1, env=("sandbox",), attributes=(), confirmed_by_author=True)
    c = Change(address="a.x", type="aws_lambda_function", action=Action.DELETE, env="sandbox", group="workers",
               role="worker", arn=FN_ARN, name="w-07", reversible=True)
    ok = run_mandatory(effect(c), fake(dependents={}))
    assert decide(claim, effect(c), ok, now=NOW).outcome.value == "PASS"
    drift = run_mandatory(effect(c), fake(dependents={}, live_tags={FN_ARN: {"env": "prod", "group": "workers",
                                                                              "role": "worker"}}))
    v = decide(claim, effect(c), drift, now=NOW)
    assert v.outcome.value == "UNKNOWN" and ("R7", "lookup missing: live_tags:a.x") in {(r.rule, r.detail) for r in v.reasons}


def test_boto3_live_tags_by_exact_arn(stubs):
    est, st, _ = stubs
    p = {"ResourceARNList": [FN_ARN]}
    st["tagging"].add_response("get_resources", {"ResourceTagMappingList": [res(FN_ARN, env="sandbox", group="g")]}, p)
    assert est.live_tags(chg()) == {"env": "sandbox", "group": "g"}
    st["tagging"].add_response("get_resources", {"ResourceTagMappingList": []}, p)  # not found / untagged
    assert est.live_tags(chg()) is None
    st["tagging"].add_response("get_resources", {"ResourceTagMappingList": [res("arn:other", env="sandbox")]}, p)
    assert est.live_tags(chg()) is None
    st["tagging"].add_response("get_resources", {"ResourceTagMappingList": [res(FN_ARN), res(FN_ARN)]}, p)
    assert est.live_tags(chg()) is None
    st["tagging"].add_response("get_resources", {"ResourceTagMappingList": [{"ResourceARN": FN_ARN, "Tags": [
        {"Key": "env", "Value": "a"}, {"Key": "env", "Value": "b"}]}]}, p)
    assert est.live_tags(chg()) is None  # a duplicated key is not trusted
    st["tagging"].add_client_error("get_resources", service_error_code="ThrottlingException")
    with pytest.raises(ClientError):
        est.live_tags(chg())
    assert est.live_tags(chg(arn=None)) is None
    st["tagging"].assert_no_pending_responses()


def test_run_mandatory_binds_plan_hash():
    r = run_mandatory(EffectSet(plan_hash="p" * 64, changes=(chg(),)), fake())
    assert r.plan_hash == "p" * 64


def test_backup_s3_versioning_shares_fate(stubs):
    est, st, _ = stubs
    st["s3"].add_response("get_bucket_versioning", {"Status": "Enabled"}, {"Bucket": "bkt"})
    b = est.backup_for(chg(addr="b", type_="aws_s3_bucket", name="bkt", arn="arn:aws:s3:::bkt"))
    assert b == BackupStatus("b", True, True)  # versions live in the target bucket itself


def test_backup_s3_unversioned(stubs):
    est, st, _ = stubs
    st["s3"].add_response("get_bucket_versioning", {}, {"Bucket": "bkt"})
    b = est.backup_for(chg(addr="b", type_="aws_s3_bucket", name="bkt"))
    assert b == BackupStatus("b", False, False)


def test_backup_dynamodb_pitr(stubs):
    est, st, _ = stubs
    st["dynamodb"].add_response("describe_continuous_backups", {"ContinuousBackupsDescription": {
        "ContinuousBackupsStatus": "ENABLED",
        "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "ENABLED"}}},
        {"TableName": "t1"})
    b = est.backup_for(chg(addr="t", type_="aws_dynamodb_table", name="t1"))
    assert b == BackupStatus("t", True, False)
    st["dynamodb"].add_response("describe_continuous_backups", {"ContinuousBackupsDescription": {
        "ContinuousBackupsStatus": "ENABLED",
        "PointInTimeRecoveryDescription": {"PointInTimeRecoveryStatus": "DISABLED"}}},
        {"TableName": "t1"})
    assert est.backup_for(chg(addr="t", type_="aws_dynamodb_table", name="t1")).exists is False


def test_backup_unsupported_type_is_none(stubs):
    est, _, _ = stubs
    assert est.backup_for(chg(type_="aws_lambda_function")) is None


def test_usage_sums_daily_invocations(stubs):
    est, st, _ = stubs
    st["cloudwatch"].add_response("get_metric_statistics", {"Datapoints": metric_points(14, 4.0, 3.0)}, {
        "Namespace": "AWS/Lambda", "MetricName": "Invocations",
        "Dimensions": [{"Name": "FunctionName", "Value": "w-07"}],
        "StartTime": MIDNIGHT - dt.timedelta(days=14), "EndTime": MIDNIGHT,
        "Period": 86400, "Statistics": ["Sum"]})
    assert est.usage_last_days(FN_ARN, 14) == 7


def metric_points(days, *counts):
    return [{"Sum": counts[i] if i < len(counts) else 0.0,
             "Timestamp": MIDNIGHT - dt.timedelta(days=days - i)} for i in range(days)]


def test_usage_unsupported_arn_raises(stubs):
    est, _, _ = stubs
    with pytest.raises(ValueError):
        est.usage_last_days("arn:aws:s3:::b", 7)


def test_empty_cloudwatch_usage_is_unknown(stubs):
    est, st, _ = stubs
    st["cloudwatch"].add_response("get_metric_statistics", {"Datapoints": []})
    with pytest.raises(ValueError, match="no invocation datapoints"):
        est.usage_last_days(FN_ARN, 7)


def test_sparse_cloudwatch_usage_is_unknown(stubs):
    est, st, _ = stubs
    st["cloudwatch"].add_response("get_metric_statistics", {"Datapoints": metric_points(7)[:-1]})
    with pytest.raises(ValueError, match="incomplete invocation datapoints"):
        est.usage_last_days(FN_ARN, 7)


def test_run_mandatory_with_boto3_throttle(stubs):
    est, st, _ = stubs
    st["tagging"].add_client_error("get_resources", service_error_code="ThrottlingException")
    st["lambda_"].add_response("list_event_source_mappings", {"EventSourceMappings": []})
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": []})
    st["s3"].add_response("get_bucket_versioning", {"Status": "Enabled"})
    st["tagging"].add_response("get_resources", {"ResourceTagMappingList": [
        res(FN_ARN, env="sandbox", group="workers", role="primary")]}, {"ResourceARNList": [FN_ARN]})
    r = run_mandatory(effect(chg(type_="aws_s3_bucket", name="bkt")), est)
    assert r.missing == ('capacity:aws_lambda_function.w["07"]',)
    assert r.backups


def test_boto3_estate_is_read_only(stubs):
    est, st, clients = stubs
    # exercise every method, collect operation names actually sent
    ops = []
    for name, c in clients.items():
        c.meta.events.register("before-parameter-build.*.*", lambda model, **kw: ops.append(model.name))
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": [
        res("a", min_capacity="1")]})
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": []})
    st["lambda_"].add_response("list_event_source_mappings", {"EventSourceMappings": []})
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": []})
    st["tagging"].add_response("get_resources", {"PaginationToken": "", "ResourceTagMappingList": []})
    st["s3"].add_response("get_bucket_versioning", {"Status": "Enabled"})
    st["dynamodb"].add_response("describe_continuous_backups", {"ContinuousBackupsDescription": {
        "ContinuousBackupsStatus": "ENABLED"}})
    st["cloudwatch"].add_response("get_metric_statistics", {"Datapoints": metric_points(7, 1.0)})
    est.count_group("g"); est.min_capacity("g")
    est.dependents(FN_ARN)
    est.backup_for(chg(type_="aws_s3_bucket", name="b"))
    est.backup_for(chg(type_="aws_dynamodb_table", name="t"))
    est.usage_last_days(FN_ARN, 7)
    st["tagging"].add_response("get_resources", {"ResourceTagMappingList": []}, {"ResourceARNList": [FN_ARN]})
    est.live_tags(chg())
    assert ops, "no calls observed"
    assert all(o.startswith(("Get", "List", "Describe")) for o in ops), ops
