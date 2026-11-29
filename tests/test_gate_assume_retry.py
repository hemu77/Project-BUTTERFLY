"""Pre-paid-run fixes in spikes/spike_a/gate.py (offline, stub STS):

1. The per-change-role assume loop retried every ClientError for 120 s and then raised
   "per-change role never became assumable" with the cause discarded. Only AccessDenied (the IAM
   propagation window) is retried; anything else is re-raised at once; the last code is kept.
2. The recorded refusal cause was only the exception class ("ClientError"). It now carries the AWS
   error code ("ClientError:ValidationError"): the code only, never the message.
"""
import pytest
from botocore.exceptions import ClientError

from minter.runner import RunRefused, _refuse_on_error
from spikes.spike_a import gate

SECRET = "arn:aws:iam::123456789012:role/secret-name AKIAEXAMPLEKEY"


def client_error(code: str, op: str = "AssumeRole") -> ClientError:
    return ClientError({"Error": {"Code": code, "Message": f"denied for {SECRET}"}}, op)


class StubSts:
    def __init__(self, outcomes):
        self.outcomes = list(outcomes)
        self.calls = []

    def assume_role(self, **kw):
        self.calls.append(kw)
        o = self.outcomes.pop(0)
        if isinstance(o, Exception):
            raise o
        return {"Credentials": o}


class Clock:
    def __init__(self):
        self.t = 1000.0

    def __call__(self):
        return self.t

    def sleep(self, s):
        self.t += s


def assume(sts, facts, clock):
    return gate._assume_when_propagated(sts, "arn:aws:iam::1:role/r", "spike-x", facts,
                                        t0=clock(), clock=clock, sleep=clock.sleep)


def test_retries_access_denied_until_assumable():
    clock, facts = Clock(), {}
    sts = StubSts([client_error("AccessDenied"), client_error("AccessDenied"), {"AccessKeyId": "k"}])
    assert assume(sts, facts, clock) == {"AccessKeyId": "k"}
    assert len(sts.calls) == 3
    assert facts["assume_retries"] == 2 and facts["assume_last_error"] == "AccessDenied"


@pytest.mark.parametrize("code", ["ValidationError", "ExpiredToken", "Throttling", "RegionDisabledException"])
def test_other_errors_are_raised_immediately(code):
    clock, facts = Clock(), {}
    sts = StubSts([client_error(code), {"AccessKeyId": "never"}])
    with pytest.raises(ClientError) as ei:
        assume(sts, facts, clock)
    assert ei.value.response["Error"]["Code"] == code
    assert len(sts.calls) == 1 and clock.t == 1000.0  # no sleep, no retry
    assert facts["assume_last_error"] == code


def test_non_client_errors_are_not_swallowed():
    clock, facts = Clock(), {}
    with pytest.raises(KeyError):
        assume(StubSts([KeyError("Credentials")]), facts, clock)


def test_timeout_keeps_the_last_error_code():
    clock, facts = Clock(), {}
    sts = StubSts([client_error("AccessDenied")] * 500)
    with pytest.raises(RunRefused, match="per-change role never became assumable"):
        assume(sts, facts, clock)
    assert facts["assume_last_error"] == "AccessDenied"
    assert 100 <= len(sts.calls) <= 121


def test_issue_uses_the_helper():
    src = gate.Path(gate.__file__).read_text()
    assert "except sts.exceptions.ClientError:" not in src
    assert src.count("_assume_when_propagated(sts, arn,") == 1


def refusal_from(exc: Exception) -> RunRefused:
    try:
        with _refuse_on_error():
            raise exc
    except RunRefused as e:
        return e
    raise AssertionError("not refused")


def test_cause_includes_the_aws_error_code_only():
    e = refusal_from(client_error("ValidationError"))
    assert str(e) == "trusted runner operation failed"  # public refusal unchanged
    cause = gate._cause(e)
    assert cause == "ClientError:ValidationError"
    assert "denied" not in cause and "arn:" not in cause and "AKIA" not in cause


def test_cause_without_aws_code_is_the_class_name():
    assert gate._cause(refusal_from(OSError("terraform show /secret/path"))) == "OSError"
    assert gate._cause(RunRefused("authorization unavailable")) is None


@pytest.mark.parametrize("code", ["", "Access Denied: arn:aws:iam::1:role/x", "x" * 200, None, 7])
def test_malformed_codes_never_leak(code):
    exc = ClientError({"Error": {"Code": code, "Message": SECRET}}, "AssumeRole")
    cause = gate._cause(refusal_from(exc))
    assert cause == "ClientError"


def test_main_records_cause_with_the_helper():
    src = gate.Path(gate.__file__).read_text()
    assert "cause = _cause(e)" in src
    assert "type(e.__context__).__name__ if" not in src
