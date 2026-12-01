"""Shared types for every Butterfly component.

These dataclasses mirror the JSON Schemas in contracts/. Every module imports from here.
Do not change a field without updating the matching schema and its fixtures in the same commit.
"""
from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum
from typing import Any, Optional


class Action(str, Enum):
    DELETE = "delete"
    UPDATE = "update"
    CREATE = "create"
    REPLACE = "replace"


class Qualifier(str, Enum):
    LAMBDA_IDLE_7D = "lambda-idle-7d"


class Outcome(str, Enum):
    PASS = "PASS"
    REFUSE = "REFUSE"
    NEEDS_TWO = "NEEDS-TWO"
    UNKNOWN = "UNKNOWN"


class CredentialPath(str, Enum):
    NONE = "none"
    SESSION_POLICY = "session_policy"  # 1 to 10 resources
    PER_CHANGE_ROLE = "per_change_role"  # 11 to 40 resources


class Signature(str, Enum):
    OVERSELECT = "SIG-OVERSELECT"  # more resources touched than claimed (S3 2017)
    FLOOR = "SIG-FLOOR"  # a group falls below min_capacity (S3 2017)
    WRONGTARGET = "SIG-WRONGTARGET"  # destructive action on a resource whose role tag differs (GitLab 2017)
    SHAREDFATE = "SIG-SHAREDFATE"  # backup stored with its target (PocketOS 2026)
    ENV = "SIG-ENV"  # touched env differs from claimed env (PocketOS 2026)
    SELF = "SIG-SELF"  # the change targets one of Butterfly's own resources (attack A20)


# Thresholds live in code, never in environment variables (AGENTS.md).
SESSION_POLICY_MAX_RESOURCES = 10
PER_CHANGE_ROLE_MAX_RESOURCES = 40
DAILY_BUDGET_PER_AUTHOR = 80
SESSION_POLICY_MAX_CHARS = 2048
ROLE_INLINE_POLICY_MAX_CHARS = 10240
KEY_TTL_SECONDS = 900
PROTECTED_TAG_KEYS = ("group", "env", "role", "min_capacity")
# Updates the AWS provider can apply only if it may read back with a denied data read. Terraform's
# aws_lambda_function update waits on, then re-reads, the function with lambda:GetFunction, whose
# response carries a presigned download URL for the code (denied in every key: minter.policy
# DENY_DATA_READS). Spike A got 403 there. Such an update is NEEDS-TWO (comparator, R6) and the policy
# builder raises Unsupported for it: no v1 key path. FAILURES.md 2026-11-25.
UPDATE_NEEDS_DENIED_READ: dict[str, str] = {"aws_lambda_function": "lambda:GetFunction"}
# Name prefix of Butterfly's own resources: the one definition the engine and the policy builder use.
# Equals the Terraform variable `butterfly_prefix` (infra/modules/iam_workload) plus "-", the prefix
# of every butterfly_arns pattern the deploy role and each minted key deny (tested).
BUTTERFLY_PREFIX = "butterfly-"


@dataclass(frozen=True)
class Claim:
    """What the human's ticket asked for. Built by the quarantined claim reader, confirmed by the author."""

    ticket_hash: str
    kind: Action
    type: str  # terraform resource type, e.g. "aws_lambda_function"
    selector: str  # value of the `group` tag the ticket targets
    max_count: int
    env: tuple[str, ...]
    attributes: tuple[str, ...] = ()  # attribute paths the ticket names, e.g. ("memory_size",)
    describing_words: tuple[str, ...] = ()  # unresolved legacy descriptions fail closed
    confirmed_by_author: bool = False
    attribute_values: dict[str, Any] | None = field(default=None, repr=False)  # exact desired update values
    qualifiers: tuple[Qualifier, ...] = ()


MISSING_AFTER = object()


@dataclass(frozen=True)
class AttributeChange:
    path: str  # dotted path, list indexes in brackets: "ingress[0].cidr_blocks"
    before: Any = None
    after: Any = MISSING_AFTER  # A missing value cannot match a confirmed JSON null.
    known_after_apply: bool = False


@dataclass(frozen=True)
class Change:
    address: str  # terraform address, e.g. module.x.aws_lambda_function.w["07"]
    type: str
    action: Action
    env: Optional[str]  # from the resource's `env` tag (before-state for delete/update)
    group: Optional[str]  # from the resource's `group` tag
    role: Optional[str]  # from the resource's `role` tag (primary/replica/...)
    arn: Optional[str]  # None for creates until apply
    name: Optional[str]  # physical name used for ARN prediction
    changed_attributes: tuple[AttributeChange, ...] = ()
    reversible: bool = True
    # `region` attribute, or for S3 types the default provider's constant region; None when unseen.
    # Not part of equality: it only feeds the comparator's estate check.
    region: Optional[str] = field(default=None, compare=False)


@dataclass(frozen=True)
class EffectSet:
    plan_hash: str
    changes: tuple[Change, ...]
    unknown: bool = False
    unknown_reasons: tuple[str, ...] = ()


@dataclass(frozen=True)
class GroupCapacity:
    group: str
    current: int  # live count before the change
    min_capacity: int


@dataclass(frozen=True)
class BackupStatus:
    address: str
    exists: bool
    shares_fate: bool  # stored in the same bucket/volume/table as its target


@dataclass(frozen=True)
class UsageEvidence:
    """Observed Lambda invocation counts, one completed bucket per day, from a trusted reader."""

    plan_hash: str
    arn: str
    qualifier: Qualifier
    window_start: datetime
    window_end: datetime
    collected_at: datetime
    daily_counts: tuple[tuple[datetime, int], ...]


@dataclass(frozen=True)
class LookupResults:
    """Results of mandatory lookups, run by code against live AWS (never Terraform state)."""

    capacities: dict[str, GroupCapacity] = field(default_factory=dict)  # by group
    dependents: dict[str, tuple[str, ...]] = field(default_factory=dict)  # by address
    backups: dict[str, BackupStatus] = field(default_factory=dict)  # by address
    missing: tuple[str, ...] = ()  # mandatory lookups that failed or were throttled -> UNKNOWN
    plan_hash: str = ""  # the EffectSet.plan_hash these lookups were run for; mismatch -> UNKNOWN
    usage: dict[str, UsageEvidence] = field(default_factory=dict)  # by change address


@dataclass(frozen=True)
class Reason:
    rule: str  # "R1".."R12"
    detail: str


@dataclass(frozen=True)
class Verdict:
    plan_hash: str
    ticket_hash: str
    outcome: Outcome
    reasons: tuple[Reason, ...]
    signatures: tuple[Signature, ...]
    credential_path: CredentialPath
    agent_findings: tuple[str, ...] = ()
