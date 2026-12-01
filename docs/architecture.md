# Architecture

The target layout from [AGENTS.md](../AGENTS.md): management account empty, tooling account runs
the minter, runner and agent, workload account holds the estate, deploy role, boundary and
per-change roles. **Today the minter, runner, estate and dogfood log still run in one account** (the
Organization's management account). The two member accounts exist and their SCPs are live:
13/13 SCP probes denied on 2026-11-28 (`spikes/spike_c/results/probes.json`). Moving the minter,
runner and estate into them is not done.

![Butterfly reference architecture on AWS: the gate flow (steps 1 to 9) from the human's ticket through the claim reader on Amazon Bedrock, the plain-code comparator, the minter and AWS STS to the trusted runner and the sandbox estate, with the S3 Object Lock log; the AgentCore managed-harness review lane (steps A to D: review agent, before_tool_call hook, Gateway with Cedar, butterfly_review tool, mint_key trap with no minting code); the IAM guardrails; and a badge: 0 keys minted in 595 live attack runs](architecture.png)

*Butterfly on AWS today: one account runs the gate. The picture leaves out the tooling/workload split (accounts and SCPs exist, not yet in use) and the caveats; both are in the table below.*

Drawn as [architecture.svg](architecture.svg) (PNG 3200 x 1414) by
`scripts/make_architecture_v2.py`, which also writes a 1200x675 dark cover,
[architecture_dark.png](architecture_dark.png). Run `pip install diagrams` (for the icon files) and
`python3 scripts/make_architecture_v2.py`; it needs `rsvg-convert`. AWS Architecture Icons used under
AWS's terms for architecture diagrams; GitHub and Terraform marks belong to their owners. Its text
twin is [architecture.mmd](architecture.mmd). The Mermaid below is the fuller target layout, by account.

```mermaid
flowchart TB
    subgraph HUMAN["People and GitHub"]
        T["Human ticket<br/>(author in requesters group)"]
        PR["Coding agent's pull request<br/>(hostile input, never read for intent)"]
        CONF["Author confirms full typed claim"]
    end

    subgraph MGMT["Management account (empty)"]
        ORG["AWS Organizations<br/>SCPs: infra/org/scp_tooling.json, scp_workload.json"]
    end

    subgraph TOOL["Tooling account"]
        subgraph AC["AgentCore managed harness (Spikes B and B2, live)"]
            H["Agent harness, Claude Haiku 5.5"]
            HOOK["before_tool_call hook<br/>spikes/spike_b/lambda/hook.py"]
            GW["AgentCore Gateway + Cedar policy"]
        end
        CR["Claim reader, quarantined<br/>Claude Haiku 5.5 on Bedrock<br/>agent/claim_reader.py<br/>title + body only; proposes, never confirms"]
        ENG["Trusted plan and effect engine<br/>engine/scan.py, engine/effect.py, engine/lookups.py"]
        CMP["Comparator verdict, plain code<br/>engine/comparator.py, engine/signatures.py<br/>PASS / REFUSE / NEEDS-TWO / UNKNOWN"]
        MINT["Minter<br/>minter/policy.py, minter/action_map.py"]
        RUN["Trusted runner<br/>minter/runner.py<br/>re-checks plan hash, applies, discards key"]
        LOG[("Dogfood log, S3 Object Lock<br/>minter/ledger.py<br/>(planned here; bucket not built)")]
    end

    subgraph WORK["Workload account"]
        PLANR["Plan role (read-only, no data reads)"]
        DEP["Deploy role<br/>(session policy path, up to 10 resources)"]
        MIAM["butterfly-minter-iam"]
        CHG["Per-change role butterfly-chg-*<br/>with permissions boundary (11 to 40)"]
        EST["Sandbox estate<br/>Lambda, DynamoDB, S3, security groups"]
    end

    T --> CR
    CR -->|"proposed claim (unconfirmed)"| CONF
    CONF -->|"confirmed claim + ticket hash"| CMP
    PR -.->|"Terraform only, scanned before plan"| ENG
    ENG -->|"plan with"| PLANR
    ENG -->|"EffectSet + lookups"| CMP
    H --> HOOK --> GW
    GW -->|"tools: get_effect, lookups, add_finding (planned)"| ENG
    H -->|"findings can only add refusals"| CMP
    CMP -->|"PASS only"| MINT
    MINT -->|"AssumeRole + session policy"| DEP
    MINT -->|"create role with boundary"| MIAM --> CHG
    MINT -->|"15-minute credentials"| RUN
    MINT -->|"entry: ticket hash, plan hash, verdict, time, prev hash"| LOG
    RUN -->|"terraform apply of the saved plan"| EST
    DEP -.-> EST
    CHG -.-> EST
    ORG -.->|"denies"| TOOL
    ORG -.->|"denies"| WORK
```

The coding agent never holds a key. The runner consumes each authorization once and verifies the
saved plan hash. The 15-minute STS credentials limit write actions and resource ARNs.

## Where each part lives and its status

| Part | Account (target) | Code | Status |
|---|---|---|---|
| Ticket and author confirmation | outside AWS (ticket service) | `minter/runner.py` confirm adapter interface | offline double; ticket service not connected |
| Claim reader | tooling | `agent/claim_reader.py`, `agent/bedrock_model.py` | offline tested; live on Haiku 5.5, 2026-12-01 UTC: 5 runs of the 30-ticket eval, accuracy target missed (`docs/PAID_RESULTS.md`) |
| Agent harness, hook, Gateway, Cedar | tooling | `spikes/spike_b/`, `spikes/spike_b2/` | live as spikes, 2026-12-01 UTC, in the management account. Spike B (test tools): hook denied its tool in 3 of 3 harness runs; Cedar verdict for harness calls INCONCLUSIVE (`spikes/spike_b/README.md` "Live run"). Spike B2: the harness agent ran Butterfly's review through `butterfly_review`, 4 of 4 cases, `mint_key` never requested or executed; the tool's claim reader used recorded replies (`spikes/spike_b2/README.md` "Live run"). The production review step is still offline (`agent/harness.py`) |
| Static scan, plan, EffectSet, lookups | tooling (plans with the plan role in workload) | `engine/` | offline tested; Spike A planned with operator credentials, not the plan role |
| Comparator | tooling | `engine/comparator.py` | offline tested; live in Spike A via `gate.py` |
| Minter, session-policy path | tooling, assumes deploy role in workload | `minter/policy.py`, `spikes/spike_a/gate.py` | live in one account (Spike A 03, 04, 05) |
| Minter, per-change role path | tooling, via `butterfly-minter-iam` in workload | `infra/modules/iam_workload/main.tf`, `spikes/spike_a/06_per_change_role.sh` | live in one account (Spike A 06, 20 deletes) |
| Trusted runner | tooling | `minter/runner.py` | live via `gate.py` in one account; production adapters not connected |
| Dogfood log | the spike's single account (bucket `butterfly-dogfood-<account>`; AGENTS.md does not name the account) | `minter/ledger.py`, `minter/runner.py`, `infra/modules/dogfood_log`, `spikes/dogfood/`, `scripts/export_dogfood.py` | live in one account: 46 entries as exported (head 46, including the Spike A re-run entries), 19 applied plans (`DOGFOOD.md`) |
| Deploy role, boundary, plan and developer roles | workload | `infra/modules/iam_workload/` | live in one account (Spike A setup) |
| SCPs | management (stored), attached to tooling and workload | `infra/org/`, `spikes/spike_c/` | live: attached to both member accounts, 13/13 probes denied (`spikes/spike_c/results/probes.json`) |
