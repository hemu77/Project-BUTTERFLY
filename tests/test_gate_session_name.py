"""Live finding 2026-11-29 UTC: dogfood teardown labels contain '/', which STS rejects in
RoleSessionName (pattern [\\w+=,.@-]{2,64}), so the gated teardown failed with a ClientError."""
import re

import pytest

from spikes.spike_a import gate

STS_SESSION_NAME = re.compile(r"[\w+=,.@-]{2,64}", re.ASCII)


@pytest.mark.parametrize("label", [
    "dogfood-teardown/00-delete-fn-10",
    "dogfood-15-tag-tbl-0-note-v2",
    "a" * 200,
    "x y:z/é",
    "",
    "b" * 58,
    "b" * 59,
])
def test_session_name_is_valid_for_sts(label):
    name = gate._session_name(label)
    assert STS_SESSION_NAME.fullmatch(name), name


def test_session_name_keeps_short_valid_labels_readable():
    assert gate._session_name("dogfood-15-tag-tbl-0-note-v2") == "spike-dogfood-15-tag-tbl-0-note-v2"


def test_long_labels_stay_distinct():
    assert gate._session_name("a" * 100 + "1") != gate._session_name("a" * 100 + "2")


def test_issue_paths_use_the_session_name():
    src = gate.Path(gate.__file__).read_text()
    assert 'RoleSessionName=f"spike-{a.label}"' not in src
    assert src.count("RoleSessionName=_session_name(a.label)") == 1  # session-policy path
    assert "_assume_when_propagated(sts, arn, _session_name(a.label)," in src  # per-change-role path
