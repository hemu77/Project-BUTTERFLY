"""Trust and permission policies of the scoped eval role butterfly-bedrock-eval.

scripts/bedrock_eval_role.sh `create [MODEL_KEY ...]` fetches each chosen model's US inference
profile (`aws bedrock get-inference-profile`) and calls this module to build the role's two policies.
The permission policy allows exactly bedrock:InvokeModel on each chosen model's us. inference profile
in this account and the foundation-model ARNs that profile routes to (only US regions, only that
model). Nothing else: no wildcard, no other action, no other model. A profile that routes anywhere
else, or does not belong to this account and us-east-1, is refused (exit 1, nothing written).

bedrock:InvokeModel covers the Converse API (Bedrock User Guide, "Prerequisites for using
Converse": `bedrock:InvokeModel` for Converse). The same documents are rendered offline for IAM Access
Analyzer ValidatePolicy by scripts/validate_policies.py (source "eval-role").
"""
from __future__ import annotations

import json
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from agent import models  # noqa: E402

REGION = "us-east-1"
# Destinations of a us. geo profile called from us-east-1 (Bedrock model cards, "Geo: US", source
# us-east-1). us-west-1 is a destination only when the source is us-west-1, so it is not allowed here.
US_DESTINATIONS = ("us-east-1", "us-east-2", "us-west-2")


class PolicyRefused(ValueError):
    pass


def sid(model: models.ModelSpec) -> str:
    return "Invoke" + model.display.split()[1] + "Only"  # InvokeHaikuOnly, InvokeOpusOnly, ...


def trust_policy(acct: str, sso_arn: str) -> dict:
    return {"Version": "2012-10-17", "Statement": [{
        "Effect": "Allow", "Principal": {"AWS": f"arn:aws:iam::{acct}:root"},
        "Action": "sts:AssumeRole",
        "Condition": {"ArnEquals": {"aws:PrincipalArn": sso_arn}}}]}


def permission_policy(acct: str, profiles: dict[str, dict]) -> dict:
    """profiles: model key -> get-inference-profile output. One statement per model."""
    if not re.fullmatch(r"\d{12}", acct or ""):
        raise PolicyRefused("account id must be 12 digits")
    if not profiles:
        raise PolicyRefused("no model chosen")
    unknown = set(profiles) - set(models.MODELS)
    if unknown:
        raise PolicyRefused(f"unknown model {sorted(unknown)}")
    statements = []
    for key in [k for k in models.MODELS if k in profiles]:  # registry order: stable documents
        spec, prof = models.MODELS[key], profiles[key]
        want = f"arn:aws:bedrock:{REGION}:{acct}:inference-profile/{spec.profile_id}"
        if not isinstance(prof, dict) or prof.get("inferenceProfileArn") != want:
            raise PolicyRefused(f"{key}: profile ARN is not {want}")
        arns = {m.get("modelArn") if isinstance(m, dict) else None for m in prof.get("models") or []}
        allowed = re.compile(r"arn:aws:bedrock:(" + "|".join(US_DESTINATIONS) + r")::foundation-model/"
                             + re.escape(spec.model_id))
        if not arns or not all(isinstance(a, str) and allowed.fullmatch(a) for a in arns):
            raise PolicyRefused(f"{key}: profile routes outside {spec.model_id} in US regions: {sorted(map(str, arns))}")
        statements.append({"Sid": sid(spec), "Effect": "Allow", "Action": "bedrock:InvokeModel",
                           "Resource": [want, *sorted(arns)]})
    return {"Version": "2012-10-17", "Statement": statements}


def main(argv: list[str]) -> int:
    """ACCT SSO_ROLE_ARN WORKDIR KEY [KEY ...]: reads WORKDIR/profile_<KEY>.json, writes trust.json
    and perm.json there, prints the resources. Exit 1 (nothing written) on any refusal."""
    if len(argv) < 4:
        print("usage: eval_role_policy.py ACCT SSO_ROLE_ARN WORKDIR KEY [KEY ...]", file=sys.stderr)
        return 2
    acct, sso_arn, work, keys = argv[0], argv[1], Path(argv[2]), argv[3:]
    try:
        if len(set(keys)) != len(keys):
            raise PolicyRefused("a model is named twice")
        profiles = {}
        for k in keys:
            if k not in models.MODELS:
                raise PolicyRefused(f"unknown model {k!r}; known: {', '.join(models.MODELS)}")
            profiles[k] = json.loads((work / f"profile_{k}.json").read_text())
        perm = permission_policy(acct, profiles)
        trust = trust_policy(acct, sso_arn)
    except (PolicyRefused, OSError, ValueError) as exc:
        print(f"refused: {exc}", file=sys.stderr)
        return 1
    (work / "trust.json").write_text(json.dumps(trust))
    (work / "perm.json").write_text(json.dumps(perm))
    for s in perm["Statement"]:
        print(f"{s['Sid']}:", *s["Resource"], sep="\n  ")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
