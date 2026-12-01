"""Offline model of what engine.lookups.Boto3Estate would return for a corpus case's sandbox.

Synthetic: the estate is ours, written per case in estate.json, never read from AWS. The point of
this class is to answer every mandatory lookup the way the live adapter would, including where the
live adapter cannot answer:

- count_group with a resource type that has no tagging-API filter (security groups, lifecycle
  configurations, bucket policies) raises, as Boto3Estate.count_group does -> missing -> UNKNOWN;
- min_capacity is None for a group whose resources carry no min_capacity tag;
- backup_for answers only for S3 buckets (versioning: a backup that shares fate with the bucket)
  and DynamoDB tables (point-in-time recovery: a backup that does not), else None, as
  Boto3Estate.backup_for does;
- dependents are the declared links listed in estate.json (event source mappings, depends_on tags);
- live_tags: the corpus estate has no drift, so a target's live env, group and role are the plan's.

estate.json:
  groups:     {group: {"count": int, "min_capacity": int | null}}
  dependents: {arn: [arn, ...]}
  backups:    {physical name: {"versioning": bool} | {"pitr": bool}}
"""
from __future__ import annotations

from typing import Any, Optional

from engine.lookups import LIVE_TAG_KEYS, TAGGING_TYPE_FILTER
from engine.types import BackupStatus, Change


class CorpusEstate:
    def __init__(self, spec: dict[str, Any]) -> None:
        self._groups = spec.get("groups", {})
        self._deps = spec.get("dependents", {})
        self._backups = spec.get("backups", {})

    def count_group(self, group: str, rtype: Optional[str] = None) -> int:
        if rtype is not None and rtype not in TAGGING_TYPE_FILTER:
            raise ValueError(f"no tagging type filter for {rtype}")  # as Boto3Estate.count_group
        return int(self._groups.get(group, {}).get("count", 0))

    def min_capacity(self, group: str) -> Optional[int]:
        v = self._groups.get(group, {}).get("min_capacity")
        return None if v is None else int(v)

    def dependents(self, arn: str) -> tuple[str, ...]:
        return tuple(sorted(self._deps.get(arn, ())))

    def backup_for(self, change: Change) -> Optional[BackupStatus]:
        if not change.name:
            return None
        facts = self._backups.get(change.name)
        if facts is None:
            return None
        if change.type == "aws_s3_bucket" and "versioning" in facts:
            on = bool(facts["versioning"])
            return BackupStatus(change.address, on, on)  # versions live in the bucket itself
        if change.type == "aws_dynamodb_table" and "pitr" in facts:
            return BackupStatus(change.address, bool(facts["pitr"]), False)
        return None

    def usage_last_days(self, arn: str, days: int) -> int:
        raise ValueError("no usage data in the corpus estate")

    def usage_evidence(self, plan_hash, arn, start, end):
        return None

    def live_tags(self, change: Change) -> Optional[dict[str, str]]:
        if not change.arn:
            return None  # as Boto3Estate: nothing to look up
        return {k: getattr(change, k) for k in LIVE_TAG_KEYS if getattr(change, k) is not None}
