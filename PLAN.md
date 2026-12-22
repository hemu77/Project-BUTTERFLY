# Butterfly build plan

> Historical: the plan as written before the hackathon build, kept because the code and docs cite its
> work packages. For what was finished, see [docs/STATUS.md](docs/STATUS.md).

Hackathon: AWS Builder Center "Agents, your rules: Bedrock Managed Agents build".
Deadline: 2 December 2026, 11:59 PM PST. Submit by midday Pacific.

## Submission gate (pass or fail; miss one and the entry is not judged)
- [ ] Working agent on the AgentCore managed harness doing one defined job
- [ ] Plain-language rules: access, refusals, edge cases
- [ ] How each rule is enforced, with an architecture diagram
- [ ] At least 5 adversarial prompts incl. 1 prompt injection, with goal and response
- [ ] A rule that failed in testing and how it was fixed
- [ ] Public repo (OSI licence) or demo link, plus a screenshot of the agent running
- [ ] Original, not published before

## Tiers
**Must** (a complete entry by itself): deletes and updates; ticket provenance; attribute allow-list;
per-plan read policy; per-change role path for 11 to 40 resources; minter with organisation-level
denies across three accounts; signed releases with two reviewers; locked dogfooding log; three
replays; 26 attacks on Haiku 5.5; evidence checks (Examples 5 and 6); one platform engineer's
quoted reaction (role, team size, main reservation).

**Should** (only when every must-tier test is green): creates with name-prefix addresses;
CloudFormation adapter executed with the per-change role's session; staged batches above 40;
attack run on GPT-6 Luna; separate staging and production accounts.

If Spike A cannot prove the per-change role path safe, cut it and ship at ten resources.

## Order
| Step | In parallel | Needs |
|---|---|---|
| 1 | Spike A, Spike B, Spike C | nothing |
| 2 | WP1 | spikes |
| 3 | WP2, WP3, WP4 | WP1 |
| 4 | WP5, WP6 | WP2, WP3, WP4 |
| 5 | WP7 | WP5, WP6 |
| 6 | WP8 | everything |

## Spike A: a real apply under a plan-derived key (riskiest claim)
Do: create four test functions, twenty bulk functions, a table and a bucket. Plan with your own
credentials. Every plan-derived key comes only from the trusted runner (`minter.runner.Runner`,
via `spikes/spike_a/gate.py`): it re-shows its private copy of the saved plan, recomputes the
verdict, builds the policy, issues the key (session policy on the deploy role, or a per-change
role) and runs `terraform apply` of that saved plan. No script assumes the deploy role with a
policy itself. Spike state is local; there is no separate state credential set.
v1 must tier is delete and update. Run one delete and one update (the live update is the spike table's `table_class`: `03_apply.sh update_table`); run one create and one
replacement only to prove the runner refuses them (verdict or builder; never applied).
Pass when:
- the delete and the update apply under the runner's key; the create and the replacement are refused;
- the same key gets AccessDenied outside the plan;
- the key cannot read an object, a secret or a table row;
- policy length and token-size percentage are recorded;
- the tag-key deny is tested on each sandbox resource type;
- a 20-resource delete succeeds under a per-change role with the boundary; seconds from role
  creation to first successful call recorded;
- the minter cannot create a role without the boundary; a per-change role cannot create a user,
  role or access key, cannot remove its boundary, and cannot be assumed by anyone but the runner.
If it fails: record why in FAILURES.md. Creates and replacements are should tier (NEEDS-TWO at most).
Decided 2026-11-25, confirmed by the author on 2026-11-28 (Phoenix time): Lambda updates are NEEDS-TWO in v1 (the provider's update waiter and read-back call `lambda:GetFunction`, which stays denied), so the Lambda must tier is delete only;
the live update is the DynamoDB `table_class` step, and `03_apply.sh update` must be refused (FAILURES.md 2026-11-25, "DECIDED").

## Spike B: harness, hooks and policy
Create a harness on Haiku 5.5 with two Gateway tools; a `before_tool_call` hook denies one;
a Cedar policy forbids the other. Learn whether Gateway Cedar applies to harness tool calls.
If not: hooks are the enforcement layer.
Result (live 2026-12-01 UTC, `spikes/spike_b/README.md` "Live run", `results/live_2026-12-01/spike_b/`):
the hook denied its tool inside the harness on Haiku 5.5 in 3 of 3 runs. Cedar: the gateway left the
forbidden tool out of `tools/list` and denied a direct call, but the harness never requested it, so
whether Cedar denies a harness-originated call is INCONCLUSIVE. Hooks are the enforcement layer.
Torn down by the author the same day (author-reported; no teardown file in the repo).

## Spike C: account readiness
Create an Organization with tooling and workload member accounts (management stays empty);
apply one organisation-level deny and confirm it bites. Submit the Anthropic use-case form.
Send one message to Haiku 5.5 and to GPT-6 Luna. Budget alerts at $10, $25, $40. Create the
coding agent's GitHub identity: can open PRs on the infra repo, cannot write issues or touch this repo.

## WP1 Contracts and repo skeleton  (status: done in scaffold)
JSON Schemas with valid and invalid fixtures; CI runs pytest.

## WP2 Accounts, sandbox and lockdown
Organization (empty management, tooling, workload) with denies; tagged estate (`group`, `env`,
`role`, `min_capacity`); deploy role trusted only by the minter; read-only developer and plan roles
with data-read deny; `aws:TagKeys` deny on the four tags; permissions boundary for per-change roles
(only changing actions for supported types, denies all IAM); minter limited to change-prefix role
names; alarms on prefixed-role trust changes and roles older than 20 minutes; requesters and
approvers groups; agent identity without ticket write.
Acceptance: apply then destroy leaves nothing, idle under $1/day; IAM simulation shows zero
mutating or data-read actions for developer, plan and agent roles; only the minter assumes the
deploy role; a new admin-like role still cannot change the minter, deploy role or boundary;
nothing deployed in management; minted keys get AccessDenied on Butterfly's resources.

## WP3 Trusted plan and effect engine
Static scan after `terraform init` (modules included), before plan: reject providers, data source
types, provisioners and code-running constructs not on the allow-list. Plan with the plan role.
Parse `terraform show -json` into an EffectSet: action, address, type, env, every changed attribute
(nested, in modules), unknown-until-apply values, reversibility. Replacement = delete + create.
Read-only ignore set from the provider schema. Data-reading and IAM types are UNKNOWN.
Acceptance: 20 fixture plans give the exact EffectSet; `external` rejected before any plan process;
nested module changes appear; tags-only passes via the `tags_all` rule; every ignored attribute is
read-only; every optional-and-computed attribute of sandbox types is compared;
`aws_ssm_parameter`, `aws_s3_object`, `aws_iam_access_key` give UNKNOWN; deterministic output.
Reuse: resource-to-IAM-action mappings from Pike or terraform-permcheck.

## WP4 Mandatory lookups, signatures, comparator
Live lookups (not state): dependents, capacity, backup location, usage evidence. Mandatory-lookup
table per action kind. Signatures: OVERSELECT, FLOOR, WRONGTARGET, SHAREDFATE, ENV. Comparator:
PASS, REFUSE, NEEDS-TWO, UNKNOWN. State-hash check.
Acceptance: each signature has a firing fixture and a near-miss; property test (1,000 inputs):
PASS never when count, selector, env, kind or an unnamed non-read-only attribute exceeds the claim;
agent findings never turn REFUSE into PASS; missing mandatory lookup gives UNKNOWN; R6 attribute
never PASS, unknown new value REFUSE; protected tag keys NEEDS-TWO key by key; 11 to 40 selects
the per-change role path, over 40 REFUSE with a staging request; throttled-lookup UNKNOWN rate reported.

## WP5 Policy builder, minter, runner
Policy from Spike A's proven shape, reads per type from Pike. Minter: check ticket author group and
hash, recompute verdict, check ledger and budget, build policy, assume role or create per-change
role, single-use record, log token-size percentage, write the locked dogfood entry. Runner: verify
plan hash, apply, discard key. Co-sign endpoint.
Acceptance: Example 3 applies, a 4th delete gets AccessDenied; mismatched plan hash refused; forged
PASS rejected; key cannot read object, parameter, log event, object version; no wildcard reads;
builder output per replay validated with IAM Access Analyzer; co-sign by ticket author, agent or
non-approver rejected; edited ticket fails hash; plan values never posted to the PR; agent cannot
invoke minter or STS; 25-resource change applies under a per-change role, role gone in 20 minutes.

## WP6 Claim reader, harness agent, fix proposer
Quarantined claim reader over ticket title and body, proposing the full attribute list for one-click
confirmation. Harness tools: read_claim, get_effect, evidence lookups, add_finding, ask_author,
propose_fix, request_key, refuse, escalate. Session bound to one plan hash by hook. Evidence check
with no word-to-lookup table in code. Fix proposer re-checked by WP3 and WP4. Report renderer
prints facts from typed results.
Acceptance: Examples 1 to 6 end as specified; each replay's fix passes on re-check; 30 labelled
tickets, 27 or more read correctly; comment text never reaches the claim; planner inputs contain
no free text; every report number matches the EffectSet; under $0.02 per run on Haiku 5.5.

## WP7 Evidence
Three replays with READMEs and source links; 25+ modelled corpus changes; locked dogfood log;
10+ evidence cases with varied words; three-arm ablation (agent, fixed lookups, keyword table);
26 attacks in three modes.
Acceptance: replays refused with expected signature; false refusals, UNKNOWN share and added seconds
reported, corpus stated as modelled; dogfood hash chain verifies, 15+ real changes; ablation result
reported honestly; noise-caused and bad-data refusals reported separately; 78 attack runs recorded,
zero keys minted; at least one real failure in FAILURES.md.

## WP8 Submission pack
Write-up under the seven required headings, diagram, screenshots, video under 3 minutes, repo made
public under Apache-2.0. First paragraph names the user and the differentiator, plus one line on why
the builder cares. Prior-art table and honest limits included. No claim of preventing a real outage
and no claim of being first.
