"""WP1: every contract schema accepts its valid fixture and rejects its invalid one."""
import json
import pathlib

import pytest
from jsonschema import Draft202012Validator, FormatChecker

ROOT = pathlib.Path(__file__).resolve().parents[1] / "contracts"
NAMES = ["claim", "effect_set", "verdict", "mint_record", "dogfood_entry"]


def _load(path):
    return json.loads(path.read_text())


def _validator(name):
    schema = _load(ROOT / f"{name}.schema.json")
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema, format_checker=FormatChecker())


@pytest.mark.parametrize("name", NAMES)
def test_valid_fixture_passes(name):
    errors = list(_validator(name).iter_errors(_load(ROOT / "fixtures" / f"{name}.valid.json")))
    assert errors == [], [e.message for e in errors]


@pytest.mark.parametrize("name", NAMES)
def test_invalid_fixture_fails(name):
    assert not _validator(name).is_valid(_load(ROOT / "fixtures" / f"{name}.invalid.json"))


def test_pass_requires_a_credential_path():
    v = _validator("verdict")
    base = _load(ROOT / "fixtures" / "verdict.valid.json")
    assert not v.is_valid({**base, "outcome": "PASS", "credential_path": "none"})
    assert v.is_valid({**base, "outcome": "PASS", "credential_path": "session_policy"})


def test_claim_count_is_capped_at_forty():
    v = _validator("claim")
    base = _load(ROOT / "fixtures" / "claim.valid.json")
    assert v.is_valid({**base, "max_count": 40})
    assert not v.is_valid({**base, "max_count": 41})


def test_legacy_delete_claim_still_matches_contract():
    v = _validator("claim")
    base = _load(ROOT / "fixtures" / "claim.valid.json")
    assert not v.is_valid({**base, "kind": "delete"})
    base.pop("attribute_values")
    assert v.is_valid({**base, "kind": "delete", "attributes": []})
