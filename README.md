# Project BUTTERFLY

A gate for AI-written infrastructure changes on AWS. An AI coding agent's Terraform change is
compared with the task a human actually asked for. If the effect fits, the change gets a
15-minute AWS key cut to fit that plan. If not, there is no key, and Butterfly explains why and
proposes the smallest change that would fit.

Built for the AWS Builder Center hackathon "Agents, your rules: Bedrock Managed Agents build",
on the Amazon Bedrock AgentCore managed harness.

**Status:** scaffold. Implementation starts with the day-one spikes in [PLAN.md](PLAN.md).

- [AGENTS.md](AGENTS.md): fixed decisions and working rules. Coding agents read this first.
- [PLAN.md](PLAN.md): spikes, work packages and acceptance criteria.
- [FAILURES.md](FAILURES.md): every rule that broke during the build, and the fix.

## Run the tests
```bash
python3 -m pip install -r requirements-dev.txt
python3 -m pytest -q
```

## Validate the policies with IAM Access Analyzer (WP5)
`scripts/validate_policies.py` renders, offline, every policy Butterfly writes: the builder's policy
for each replay's fix plan, each attack control's minted key, Spike A's delete, table update and
20-function per-change role policy (plus its trust policy), and the infra policies rendered with
`terraform plan -refresh=false` and fake credentials (boundary, deploy, plan, developer, minter,
backend, trust policies) and the estate Lambda execution role trust policy from `infra/envs/sandbox/iam`, plus the SCPs. All account IDs in them are placeholders. Without `--live`
it makes no AWS call.

With `--live` it calls `accessanalyzer ValidatePolicy` (read-only, no charge) once per document:
`IDENTITY_POLICY` for session, inline and boundary policies, `RESOURCE_POLICY` with
`AWS::IAM::AssumeRolePolicyDocument` for trust policies, `SERVICE_CONTROL_POLICY` for SCPs. It writes
`results/access_analyzer.json` (never overwritten) listing every finding. Pass: zero `ERROR` and zero
`SECURITY_WARNING`. Exit 0 pass, 1 findings fail the rule, 2 refused, 4 render or API error.

In AWS CloudShell (us-east-1, any identity allowed `access-analyzer:ValidatePolicy`; Terraform and
the venv from `spikes/spike_a/01_setup.sh`), from the repository root:
```bash
source ~/.butterfly-venv/bin/activate
python scripts/validate_policies.py                      # offline render, lists 23 documents
I_APPROVE=validate-policies python scripts/validate_policies.py --live
```

## Licence
Apache-2.0. See [LICENSE](LICENSE).
