# Security policy

Butterfly is a research prototype built for a hackathon. It gates AI-written Terraform changes and
mints short-lived AWS credentials, so a flaw in it can matter. Please report one privately.

## How to report

- Preferred: GitHub private vulnerability reporting. On the repository page, open
  **Security > Report a vulnerability**.
- If that is not available to you, open a GitHub issue that says only that you have a security
  report and how to reach you. Do not put exploit details, keys or account IDs in a public issue.

Include the commit, the input (ticket, plan JSON or Terraform) that shows the problem, what you
expected and what happened. Reports are handled on a best-effort basis; there is no bug bounty.

## In scope

- Any input that makes the gate return PASS, or mint a key, for a change the ticket did not claim
  (the rules are in `AGENTS.md`; known residuals are listed in `docs/SUBMISSION.md` section 7).
- A minted policy, deploy role, permissions boundary or SCP in `infra/` that grants more than the
  plan needs, or lets the agent or developer role mutate AWS.
- Tampering with the dogfood log or `DOGFOOD.md` that verification does not detect.
- Error paths that fail open (any error must give UNKNOWN or a refusal).

## Out of scope

- Findings that need the attacker to already hold the minter, runner or deploy credentials.
- Third-party services (AWS, Amazon Bedrock, GitHub) themselves.
- Known limits already documented in `docs/SUBMISSION.md` and `FAILURES.md`.

## Use only sandbox accounts

Butterfly is not production software. Run it only in dedicated sandbox AWS accounts that hold
nothing you need. The offline test suite needs no AWS account at all.
