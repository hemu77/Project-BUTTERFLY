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

## Licence
Apache-2.0. See [LICENSE](LICENSE).
