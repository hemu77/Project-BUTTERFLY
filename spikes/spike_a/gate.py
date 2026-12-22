#!/usr/bin/env python3
"""Spike A trusted-runner harness: the only way a spike script gets a plan-derived key.

It wires minter.runner.Runner to live AWS for one saved plan:
  confirm   the operator's stand-in confirmation (spike only: the real one comes from the
            ticket author through the co-sign endpoint, WP5)
  show      `terraform show -json` on the runner's private snapshot
  estate    Boto3Estate over the caller's read-only calls
  issue     session path: sts:AssumeRole on butterfly-deploy with the plan-derived session policy
            role path: butterfly-minter-iam creates butterfly-chg-spike-* with the boundary and
            the plan-derived inline policy; the role is deleted when the context closes
  apply     `terraform apply SNAPSHOT` under the key (optionally after --before-apply SCRIPT under
            the same key), or --probe SCRIPT (spike only) to test what the same key is denied.
            A probe is not handed the snapshot; the key still permits in-plan actions, so probe scripts must not mutate.

  aa check  before any authorization (so before any key): IAM Access Analyzer CheckNoNewAccess against
            a ceiling from the claim and plan, and CheckAccessNotGranted for IAM, the state bucket,
            Butterfly's own resources and the minter principal, and broad data reads
            (minter.formal_check). On by default; --no-aa-check turns it off with a warning and
            the record says aa_check=off. Results go to the record as aa_checks. 5 paid calls per
            passing mint ($0.0020 each, https://aws.amazon.com/iam/access-analyzer/pricing/).
  dogfood   --dogfood: every authorize outcome appends one entry to the locked log, and every
            apply under a key one more (APPLIED or APPLY-FAILED)
            (minter.ledger.DogfoodLog over S3ObjectLockStore, bucket
            engine.signatures.dogfood_bucket_name(account)), written with the caller's own
            identity (the minter stand-in), never with a minted key. A PASS entry is written before
            the single-use authorization exists. --no-dogfood (lib.sh DOGFOOD=off, printed as a
            warning): probe runs only; --probe with --dogfood is refused.

Exit 0: applied (or probe ran). Exit 4: apply or probe failed.
Exit 5: the verdict was not PASS. Exit 6: the policy builder refused the action (Unsupported).
Exit 7: the dogfood log write failed. Before a PASS: no authorization, no key. After an apply:
        the change happened but is not counted as applied (no APPLIED entry).
Exit 8: --expect-refusal and the verdict was PASS: nothing applied, no key minted (the unused
        authorization expires); the PASS entry stays in the log.
Exit 10: the IAM Access Analyzer formal check did not PASS (FAIL, error, throttling): no key.
Exit 3: any other runner refusal, including adapter errors (never counted as an expected refusal).
Usage (from lib.sh `gate`):
  gate.py --label L --claim CLAIM.json --saved-plan P.tfplan --tf-dir TF --state-dir S
          --record OUT.json (--dogfood | --no-dogfood)
          [--probe SCRIPT | --expect-refusal | --before-apply SCRIPT] [--no-aa-check]
"""
from __future__ import annotations

import argparse
from contextlib import contextmanager
from datetime import UTC, datetime
from hashlib import sha256
import json
import os
import re
from pathlib import Path
import shutil
import subprocess
import sys
import time
from uuid import uuid4

REPO = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(REPO))

import boto3  # noqa: E402
from botocore.config import Config  # noqa: E402
from jsonschema import Draft202012Validator  # noqa: E402

from engine.comparator import decide  # noqa: E402
from engine.lookups import Boto3Estate, run_mandatory  # noqa: E402
from engine.pipeline import effect_from_plan  # noqa: E402
from engine.signatures import butterfly_arn_patterns, dogfood_bucket_name, own_resource_patterns  # noqa: E402
from engine.types import Action, Claim, CredentialPath, Qualifier  # noqa: E402
from minter.action_map import Unsupported  # noqa: E402
from minter.formal_check import AA_CHECK_DEFAULT_ON, FormalChecker  # noqa: E402
from minter.policy import change_role_trust_policy  # noqa: E402
from minter.ledger import APPLY_OUTCOMES, DogfoodLog, S3ObjectLockStore  # noqa: E402
from minter.runner import (  # noqa: E402
    DOGFOOD_WRITE_FAILED, FORMAL_CHECK_FAILED, AuthorizationStore, ConfirmedClaim, RunRefused, Runner, TerraformShow,
)

REGION = "us-east-1"
CLAIM_SCHEMA = json.loads((REPO / "contracts" / "claim.schema.json").read_text(encoding="utf-8"))
TAG = {"Key": "butterfly-spike", "Value": "a"}
# Credentials the child process must not inherit, so the minted key is the only one it has.
_CRED_ENV = ("AWS_PROFILE", "AWS_DEFAULT_PROFILE", "AWS_CONTAINER_CREDENTIALS_FULL_URI",
             "AWS_CONTAINER_CREDENTIALS_RELATIVE_URI", "AWS_CONTAINER_AUTHORIZATION_TOKEN",
             "AWS_CONTAINER_AUTHORIZATION_TOKEN_FILE", "AWS_WEB_IDENTITY_TOKEN_FILE", "AWS_ROLE_ARN",
             "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "AWS_SESSION_TOKEN", "AWS_SHARED_CREDENTIALS_FILE",
             "AWS_CONFIG_FILE")


def _session_name(label: str) -> str:
    """STS RoleSessionName for a change label: only [\\w+=,.@-], at most 64 characters.
    Teardown labels contain '/', which STS rejects (seen live 2026-11-29 UTC)."""
    name = "spike-" + re.sub(r"[^\w+=,.@-]", "-", label, flags=re.ASCII)
    if len(name) > 64:
        name = name[:51] + "-" + sha256(label.encode()).hexdigest()[:12]
    return name


def _record(path: Path, **fields) -> None:
    data = json.loads(path.read_text()) if path.exists() else []
    data.append({"at": datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ"), **fields})
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2) + "\n")


def _claim(raw: dict) -> Claim:
    # A field this function does not know (say, a misspelled "qualifiers") must stop the gate, not be ignored.
    errors = sorted(e.message for e in Draft202012Validator(CLAIM_SCHEMA).iter_errors(raw))
    if errors:
        raise ValueError("claim does not match contracts/claim.schema.json: " + "; ".join(errors[:5]))
    return Claim(ticket_hash=raw["ticket_hash"], kind=Action(raw["kind"]), type=raw["type"],
                 selector=raw["selector"], max_count=raw["max_count"], env=tuple(raw["env"]),
                 attributes=tuple(raw.get("attributes", ())),
                 describing_words=tuple(raw.get("describing_words", ())),
                 attribute_values=raw.get("attribute_values"),
                 qualifiers=tuple(Qualifier(q) for q in raw.get("qualifiers", ())),
                 confirmed_by_author=raw["confirmed_by_author"] is True)


def _key_env(creds: dict) -> dict:
    env = {k: v for k, v in os.environ.items() if k not in _CRED_ENV}
    env.update(AWS_ACCESS_KEY_ID=creds["AccessKeyId"], AWS_SECRET_ACCESS_KEY=creds["SecretAccessKey"],
               AWS_SESSION_TOKEN=creds["SessionToken"], AWS_DEFAULT_REGION=REGION, AWS_REGION=REGION,
               AWS_EC2_METADATA_DISABLED="true", AWS_PAGER="")
    # An empty shared config keeps the CLI and the provider off ~/.aws.
    env["AWS_CONFIG_FILE"] = env["AWS_SHARED_CREDENTIALS_FILE"] = os.devnull
    return env


def _delete_role(iam, name: str) -> bool:
    """Best effort per step: a missing inline policy must not leave the role behind."""
    for call in (lambda: iam.delete_role_policy(RoleName=name, PolicyName="change"),
                 lambda: iam.delete_role(RoleName=name)):
        try:
            call()
        except iam.exceptions.NoSuchEntityException:
            pass
        except Exception as e:  # noqa: BLE001 - reported, then checked by the caller script
            print(f"WARNING: could not clean up {name}: {type(e).__name__}", file=sys.stderr)
            return False
    return True


def _explain(terraform: Path, tf_dir: Path, plan: Path, claim: Claim, estate,
             own_arns: tuple[str, ...]) -> list[str]:
    """Recompute the verdict read-only and list its reasons. Grants nothing."""
    try:
        data = plan.read_bytes()
        plan_json = TerraformShow(terraform, tf_dir)(plan)
        schema = json.loads(subprocess.run([str(terraform), "providers", "schema", "-json"], cwd=tf_dir,
                                           check=True, capture_output=True).stdout)
        effect = effect_from_plan(plan_json, data, schema, claim)
        now = datetime.now(UTC)
        v = decide(claim, effect, run_mandatory(effect, estate, claim=claim, now=now), agent_findings=(),
                   author_daily_used=0, now=now, own_arns=own_arns)
        return [f"{r.rule}: {r.detail}" for r in v.reasons] + [s.value for s in v.signatures]
    except Exception as e:  # noqa: BLE001 - diagnostics must never change the outcome
        return [f"explain failed: {type(e).__name__}"]


_AWS_CODE = re.compile(r"[A-Za-z][A-Za-z0-9.]{0,63}", re.ASCII)


def _aws_error_code(exc: BaseException | None) -> str | None:
    """The AWS error code of a botocore ClientError, if it is a plain identifier; never the message."""
    response = getattr(exc, "response", None)
    error = response.get("Error") if isinstance(response, dict) else None
    code = error.get("Code") if isinstance(error, dict) else None
    return code if isinstance(code, str) and _AWS_CODE.fullmatch(code) else None


def _cause(e: RunRefused) -> str | None:
    """Operator diagnostic for a refusal: the class of the error the runner hid (`from None` keeps
    __context__), plus the AWS error code for a ClientError (ClientError:ValidationError). Only
    the class name and the code, never the message, so no ARN or credential reaches the record."""
    ctx = e.__context__
    if ctx is None:
        return None
    code = _aws_error_code(ctx)
    return f"{type(ctx).__name__}:{code}" if code else type(ctx).__name__


# AssumeRole on a just-created role fails with AccessDenied until IAM propagates it; nothing else
# is a propagation symptom, so every other error is raised at once.
_PROPAGATION_CODES = frozenset({"AccessDenied"})


def _assume_when_propagated(sts, arn: str, session_name: str, facts: dict, *, t0: float,
                            deadline_s: float = 120, clock=time.time, sleep=time.sleep) -> dict:
    retries = 0
    while clock() - t0 < deadline_s:
        try:
            return sts.assume_role(RoleArn=arn, RoleSessionName=session_name, DurationSeconds=900)["Credentials"]
        except Exception as exc:
            code = _aws_error_code(exc)
            facts["assume_last_error"] = code or type(exc).__name__
            if code not in _PROPAGATION_CODES:
                raise
            retries += 1
            facts["assume_retries"] = retries
            sleep(1)
    raise RunRefused("per-change role never became assumable")


EXIT_FORMAL_CHECK = 10


def _formal_checker(enabled: bool, client_factory, target: dict, principal: str) -> FormalChecker | None:
    """The Access Analyzer check for the live mint path; None only when the operator turned it off."""
    if not enabled:
        return None
    return FormalChecker.from_target(client_factory(), target, extra_protected_arns=(principal,))


def _aa_client():
    # botocore's standard retries (3 attempts) are the only retries; a final throttle refuses.
    return boto3.client("accessanalyzer", region_name=REGION,
                        config=Config(retries={"mode": "standard", "max_attempts": 3}))


def _aa_check_enabled(a: argparse.Namespace) -> bool:
    return AA_CHECK_DEFAULT_ON and not a.no_aa_check


def _refusal_code(e: RunRefused, *, expect_needs_two: bool = False) -> int:
    if str(e) == DOGFOOD_WRITE_FAILED:
        return 7
    if str(e) == FORMAL_CHECK_FAILED:
        return EXIT_FORMAL_CHECK
    if str(e).startswith("saved plan verdict is "):
        if expect_needs_two and str(e) != "saved plan verdict is NEEDS-TWO":
            return 9
        return 5
    if isinstance(e.__context__, Unsupported):  # runner re-raises `from None`; context is kept
        return 6
    return 3


def _run_under_key(snapshot: Path, creds: dict, *, terraform: Path, tf_dir: Path, probe: str | None,
                   before_apply: str | None, facts: dict, run=None) -> int:
    """Everything that runs under the minted key. A probe (bash script) tests what the key may and may
    not do and is not handed the snapshot; the key still permits in-plan actions, so probe scripts must not mutate (04's control call is an idempotent no-op). Otherwise `terraform apply SNAPSHOT`,
    optionally after a --before-apply script under the same key (e.g. wait for a per-change role's
    policy to propagate); if that script fails, nothing is applied and its exit code is the result."""
    run = run or (lambda cmd, env: subprocess.run(cmd, env=env))
    env = _key_env(creds)
    t0 = time.time()
    if probe:
        rc = run(["bash", probe], env).returncode
        facts.update(mode="probe", exit_code=rc, seconds=round(time.time() - t0, 1))
        return rc
    facts["mode"] = "apply"
    if before_apply:
        brc = run(["bash", before_apply], env).returncode
        facts["before_apply_exit"] = brc
        if brc != 0:
            facts.update(exit_code=brc, applied=False, seconds=round(time.time() - t0, 1))
            return brc
    rc = run([str(terraform), f"-chdir={tf_dir}", "apply", "-input=false", "-auto-approve", str(snapshot)],
             env).returncode
    facts.update(exit_code=rc, applied=True, seconds=round(time.time() - t0, 1))
    return rc


def _dogfood_log(s3_client, account: str) -> DogfoodLog:
    """The locked log, written with the caller's (minter's) own S3 client. Never a minted key."""
    return DogfoodLog(S3ObjectLockStore(s3_client, dogfood_bucket_name(account)))


def _dogfood_facts(facts: dict, entry: dict | None, enabled: bool) -> None:
    if not enabled:
        facts["dogfood"] = "off"
    elif entry is None:
        facts["dogfood"] = "no entry"
    else:
        facts.update(dogfood="written", dogfood_seq=entry["seq"], dogfood_outcome=entry["outcome"],
                     dogfood_entry_hash=entry["entry_hash"])


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser()
    for name in ("--label", "--claim", "--saved-plan", "--tf-dir", "--state-dir", "--record"):
        p.add_argument(name, required=True)
    p.add_argument("--probe", help="spike only: run this bash script under the key instead of applying")
    p.add_argument("--before-apply",
                   help="bash script run under the key before the normal (logged) apply; nonzero = not applied")
    p.add_argument("--expect-refusal", action="store_true",
                   help="a deliberate refusal: never apply, even if the verdict is PASS (exit 8)")
    p.add_argument("--expect-needs-two", action="store_true",
                   help="require the original NEEDS-TWO verdict; any other verdict fails the probe")
    log_choice = p.add_mutually_exclusive_group(required=True)
    log_choice.add_argument("--dogfood", action="store_true",
                            help="append every authorize outcome to the locked dogfood log")
    log_choice.add_argument("--no-dogfood", action="store_true", help="Spike A pre-dogfood steps only")
    p.add_argument("--no-aa-check", action="store_true",
                   help="skip the IAM Access Analyzer formal check (on by default; prints a warning)")
    return p


def main() -> int:
    p = _parser()
    a = p.parse_args()
    if a.expect_needs_two:
        a.expect_refusal = True
    if a.expect_refusal and a.probe:
        p.error("--expect-refusal and --probe are exclusive")
    if a.before_apply and (a.probe or a.expect_refusal):
        p.error("--before-apply goes with a real apply: not with --probe or --expect-refusal")
    if a.probe and a.dogfood:
        p.error("--probe tests a key and is not a change; it cannot be logged as one (set DOGFOOD=off)")
    if a.no_dogfood:
        print(f"WARNING: --no-dogfood: gate run {a.label} is NOT written to the locked dogfood log",
              file=sys.stderr)

    aa_on = _aa_check_enabled(a)
    if not aa_on:
        print(f"WARNING: --no-aa-check: gate run {a.label} skips the IAM Access Analyzer formal check",
              file=sys.stderr)

    state = Path(a.state_dir).resolve()
    tf_dir = Path(a.tf_dir).resolve()
    plan = Path(a.saved_plan).resolve()
    out = Path(a.record).resolve()
    terraform = Path(shutil.which("terraform") or "terraform").resolve()
    staging = state / "runner-staging"
    staging.mkdir(mode=0o700, exist_ok=True)

    sts = boto3.client("sts", region_name=REGION)
    caller = sts.get_caller_identity()
    account, caller_arn = caller["Account"], caller["Arn"]
    if caller_arn.endswith(":root"):
        print("REFUSING: root caller", file=sys.stderr)
        return 2
    principal = caller_arn
    if ":assumed-role/" in caller_arn:
        role_name = caller_arn.split("/")[1]
        principal = boto3.client("iam").get_role(RoleName=role_name)["Role"]["Arn"]
    try:  # refuse an unusable caller up front, before any change role could be created
        change_role_trust_policy(principal)
    except ValueError as e:
        print(f"REFUSING: caller cannot be trusted by a change role: {e}", file=sys.stderr)
        return 2

    plan_hash = sha256(plan.read_bytes()).hexdigest()
    try:
        claim = _claim(json.loads(Path(a.claim).read_text()))
    except ValueError as e:
        print(f"REFUSING: {e}", file=sys.stderr)
        return 2
    confirmation = ConfirmedClaim(f"spike-a-{a.label}-{uuid4()}", caller_arn, claim, plan_hash)

    schema = json.loads(subprocess.run([str(terraform), "providers", "schema", "-json"], cwd=tf_dir,
                                       check=True, capture_output=True).stdout)
    estate = Boto3Estate(
        tagging=boto3.client("resourcegroupstaggingapi", region_name=REGION),
        lambda_=boto3.client("lambda", region_name=REGION), s3=boto3.client("s3", region_name=REGION),
        dynamodb=boto3.client("dynamodb", region_name=REGION),
        cloudwatch=boto3.client("cloudwatch", region_name=REGION),
        dynamodbstreams=boto3.client("dynamodbstreams", region_name=REGION))
    bucket = f"bf-spike-a-{account}"
    target = dict(account_id=account, region=REGION, state_bucket=bucket, state_key="spike-a/no-remote-state",
                  butterfly_arns=butterfly_arn_patterns(account, REGION))
    facts: dict = {"label": a.label, "plan_hash": plan_hash, "ticket_hash": claim.ticket_hash,
                   "aa_check": "on" if aa_on else "off"}
    dogfood = _dogfood_log(boto3.client("s3", region_name=REGION), account) if a.dogfood else None

    @contextmanager
    def issue(policy: str, path: CredentialPath, expires_at: datetime):
        facts.update(credential_path=path.value, policy_chars=len(policy),
                     authorization_seconds_left=round(expires_at.timestamp() - time.time(), 1))
        if path is CredentialPath.SESSION_POLICY:
            # STS floor is 900 s, so the key can outlive the authorization by the seconds already used.
            r = sts.assume_role(RoleArn=f"arn:aws:iam::{account}:role/butterfly-deploy",
                                RoleSessionName=_session_name(a.label), DurationSeconds=900, Policy=policy)
            facts["packed_policy_size_percent"] = r.get("PackedPolicySize")
            try:
                yield r["Credentials"]
            finally:
                facts["key_discarded"] = True
            return
        if path is not CredentialPath.PER_CHANGE_ROLE:
            raise RunRefused("no credential on this path")
        m = sts.assume_role(RoleArn=f"arn:aws:iam::{account}:role/butterfly-minter-iam",
                            RoleSessionName="spike-minter", DurationSeconds=900)["Credentials"]
        iam = boto3.client("iam", aws_access_key_id=m["AccessKeyId"], aws_secret_access_key=m["SecretAccessKey"],
                           aws_session_token=m["SessionToken"])
        name = f"butterfly-chg-spike-{int(time.time())}"
        trust = change_role_trust_policy(principal)
        t0 = time.time()
        arn = iam.create_role(RoleName=name, AssumeRolePolicyDocument=json.dumps(trust),
                              PermissionsBoundary=f"arn:aws:iam::{account}:policy/butterfly-chg-boundary",
                              MaxSessionDuration=3600, Tags=[TAG])["Role"]["Arn"]
        try:
            iam.put_role_policy(RoleName=name, PolicyName="change", PolicyDocument=policy)
            facts.update(role=name, role_created_to_policy_attached_s=round(time.time() - t0, 1))
            creds = _assume_when_propagated(sts, arn, _session_name(a.label), facts, t0=t0)
            facts["role_created_to_first_assume_s"] = round(time.time() - t0, 1)
            yield creds
        finally:
            facts["role_deleted"] = _delete_role(iam, name)
            facts["role_age_at_delete_s"] = round(time.time() - t0, 1)

    def apply(snapshot: Path, creds: dict) -> int:
        return _run_under_key(snapshot, creds, terraform=terraform, tf_dir=tf_dir, probe=a.probe,
                              before_apply=a.before_apply, facts=facts)

    runner = Runner(store=AuthorizationStore(state / "authorizations.sqlite"), staging=staging,
                    confirm=lambda cid: confirmation if cid == confirmation.confirmation_id else None,
                    show=TerraformShow(terraform, tf_dir), issue=issue, apply=apply, estate=estate,
                    provider_schema=schema, policy_target=target,
                    author_daily_used=lambda _author: 0,  # spike: one operator, no ledger yet
                    findings=lambda _plan, _ticket: (),  # spike: no agent yet (WP6)
                    formal_check=_formal_checker(aa_on, _aa_client, target, principal),
                    dogfood=dogfood, apply_succeeded=lambda rc: rc == 0)
    try:
        try:
            nonce = runner.authorize(plan, plan_hash, confirmation.confirmation_id)
        finally:
            _dogfood_facts(facts, runner.last_dogfood_entry, a.dogfood)
            if runner.last_aa_checks is not None:
                facts["aa_checks"] = runner.last_aa_checks
        if a.expect_refusal:  # never reaches issue(): no key exists for this plan
            _record(out, **facts, status="unexpected_pass_not_applied", exit=8)
            print(f"UNEXPECTED PASS {a.label}: expected a refusal; not applied, no key minted", file=sys.stderr)
            return 8
        try:
            rc = runner.apply(nonce, plan)
        finally:
            if a.dogfood and runner.last_dogfood_entry and runner.last_dogfood_entry["outcome"] in APPLY_OUTCOMES:
                facts.update(dogfood_apply_seq=runner.last_dogfood_entry["seq"],
                             dogfood_apply_outcome=runner.last_dogfood_entry["outcome"])
    except RunRefused as e:
        code = _refusal_code(e, expect_needs_two=a.expect_needs_two)
        if code in (5, 9):  # operator diagnostics only: the runner stays silent about why
            facts["verdict_reasons"] = _explain(terraform, tf_dir, plan, claim, estate,
                                                 tuple(own_resource_patterns(target["butterfly_arns"], bucket)))
        cause = _cause(e)
        _record(out, **facts, status="refused", reason=str(e), cause=cause, exit=code)
        print(f"RUNNER REFUSED {a.label} (exit {code}): {e} [{cause}]", file=sys.stderr)
        for line in facts.get("verdict_reasons", ()):
            print(f"  reason: {line}", file=sys.stderr)
        return code
    _record(out, **facts, status="success" if rc == 0 else "failed")
    print(json.dumps(facts))
    return 0 if rc == 0 else 4


if __name__ == "__main__":
    sys.exit(main())
