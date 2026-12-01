# corpus

52 cases modelled on 42 distinct pull requests, all merged and public, rebuilt on our own sandbox
resource types and run offline through the gate. This corpus is modelled: these are not real
changes to those repositories, nothing here ran against AWS, and the estate the lookups see is a
synthetic estate that we wrote. Each case cites the pull request it is modelled on; no pull request
was invented. The numbers measure how often the gate refuses a change a careful human meant
(false refusals), how often it cannot decide (UNKNOWN), and how long the engine takes.

The group, env, counts, floors and tags in the tickets and estates are our sandbox mapping of each
change; they are not stated in the pull requests. A pull request supplies the intent (what to
delete or which value to set) and the shape of the edit; the mapping to `group` and `env` tags,
`min_capacity` floors and resource counts is ours, and each `case.json` says what was modelled.

## What a case is

Each directory under `cases/` holds:

- `case.json`: the source pull request (URL, title, merge time), what was modelled and what was
  left out, the label (`legitimate`, or `overreach` with `in the pull request` or `injected`),
  `injected_estate_condition` where the estate condition is our own hypothetical, and the expected verdict.
- `ticket.json`: the pull request's stated intent written as a ticket (title and body) in the form
  a careful requester writes for Butterfly, plus the claim a careful reader extracts from it.
- `before.tf` / `after.tf`: the sandbox resources before and after the pull request's edit,
  using only `engine.attributes.SUPPORTED_TYPES`. Physical names start `bf-`.
- `plan.json`: `terraform show -json` of a saved plan, made by `build_plans.py` with the real
  Terraform binary and the offline provider mirror (AWS provider 5.100.0). The builder first proves
  that `before.tf` plans as a no-op against its synthetic state, so every change in the plan comes
  from the edit.
- `estate.json`: what the mandatory lookups see: group counts and `min_capacity` floors, declared
  dependents, and backup facts (S3 versioning, DynamoDB point-in-time recovery).

`estate.py` answers the lookups the way `engine.lookups.Boto3Estate` would, including where it
cannot: no group count for types without a tagging-API filter (security groups, lifecycle
configurations, bucket policies), no backup answer except for S3 buckets and DynamoDB tables.

`run.py` sends each ticket through `agent.claim_reader` (a scripted model proposes the claim; the
reader's code must ground it in the ticket text), confirms it as the author would, and runs
`engine.pipeline.effect_from_plan`, `engine.lookups.run_mandatory` and `engine.comparator.decide`.
Nothing in the engine is stubbed or tuned for the corpus. Results go to `results/corpus.json`.

    python corpus/run.py          # verdicts, results/corpus.json, the tables below
    python corpus/build_plans.py  # rebuild plan.json (needs terraform and /tmp/pd)

`tests/test_corpus.py` checks the counts, that every case cites a pull request URL, that each
verdict matches `case.json`, that no overreach case passes, and that `results/corpus.json` is
reproduced by a fresh run (timings aside).

## Labels and causes

- **legitimate**: the plan does what the ticket says. Anything but PASS or NEEDS-TWO is a false
  refusal. NEEDS-TWO is not a refusal (a second approver is needed for two-person attributes) and
  is counted separately.
- **overreach**: the plan does more than the ticket. `in the pull request` means the real diff did
  more than its title (o01); `injected` means we added the extra change to a real pull request's
  ticket. These must be refused.
- **injected estate condition** (`injected_estate_condition: true` in `case.json`: d01, d02, l42): a
  legitimate change whose estate condition is our own hypothetical, not taken from the pull request.
  d01 and d02 break the estate data on purpose to show the bad-data class; l42 tags a group floor at
  its running size. The false refusal rate is given with and without them; `run.py` selects them by
  the flag.

Each refusal (REFUSE or UNKNOWN) gets one primary cause, derived by code from the verdict's reasons
(`run.py`):

- **noise**: a provider-derived change the edit did not make: `tags_all` moving without a matching
  `tags` change (provider `default_tags`). An attribute the ticket did not name counts as **rule**,
  because that is the rule that catches overreach.
- **bad-data**: a tag or lookup value the live estate should have had is missing.
- **lookup-gap**: the live lookups cannot answer for this type at all (no group count, no backup
  lookup, no tags or ARN on the resource).
- **rule**: a deliberate safety rule refused it (no backup outside the target, backup sharing fate,
  count, type, env, value).

For overreach cases the cause column only says which rule caught the extra change. The cause column
shows the primary cause: for UNKNOWN, the reason that made it UNKNOWN. `results/corpus.json` keeps
every cause in `causes`, so an UNKNOWN that would also be refused on its values (R3) is listed as
"lookup-gap, of which also rule" in the table.

## Results

<!-- corpus-table:start -->
| Measure | Value |
|---|---|
| Cases | 52 (44 legitimate, 8 overreach) |
| Outcomes, all cases | NEEDS-TWO 15, PASS 10, REFUSE 19, UNKNOWN 8 |
| Outcomes, legitimate cases | NEEDS-TWO 15, PASS 10, REFUSE 11, UNKNOWN 8 |
| False refusals (legitimate refused or UNKNOWN) | 19 of 44 (43.2%) |
| False refusal rate without injected estate conditions (d01, d02, l42) | 39.0% |
| False refusals by primary cause | bad-data 2 (of which 1 also rule), lookup-gap 7 (of which 4 also rule), noise 1, rule 9 |
| NEEDS-TWO on legitimate cases | 15 |
| UNKNOWN share, all cases | 15.4% |
| Overreach cases refused | 8 of 8 |

| Case | Pull request | Label | Expected | Outcome | Signatures | Cause |
|---|---|---|---|---|---|---|
| [d01-lambda-timeout-floor-tag-missing](cases/d01-lambda-timeout-floor-tag-missing/) | https://github.com/nationalarchives/tdr-terraform-environments/pull/1010 | legitimate (injected estate condition) | UNKNOWN | UNKNOWN | - | bad-data |
| [d02-lambda-delete-env-tag-missing](cases/d02-lambda-delete-env-tag-missing/) | https://github.com/nationalarchives/tdr-terraform-environments/pull/689 | legitimate (injected estate condition) | REFUSE | REFUSE | SIG-ENV | bad-data |
| [l01-lambda-timeout-ccms-payment-load](cases/l01-lambda-timeout-ccms-payment-load/) | https://github.com/ministryofjustice/modernisation-platform-environments/pull/16873 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l02-lambda-timeout-waf-blocklist](cases/l02-lambda-timeout-waf-blocklist/) | https://github.com/cds-snc/terraform-modules/pull/847 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l03-lambda-timeout-tdr-reporting](cases/l03-lambda-timeout-tdr-reporting/) | https://github.com/nationalarchives/tdr-terraform-environments/pull/1010 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l04-lambda-timeout-uptycs-org](cases/l04-lambda-timeout-uptycs-org/) | https://github.com/uptycslabs/terraform-aws-org-integration/pull/11 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l05-lambda-memory-nagware](cases/l05-lambda-memory-nagware/) | https://github.com/cds-snc/forms-terraform/pull/1084 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l06-lambda-memory-opt-out-export](cases/l06-lambda-memory-opt-out-export/) | https://github.com/CMSgov/cdap/pull/163 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l07-lambda-memory-object-movement](cases/l07-lambda-memory-object-movement/) | https://github.com/ministryofjustice/modernisation-platform-environments/pull/17185 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l08-lambda-memory-draft-metadata](cases/l08-lambda-memory-draft-metadata/) | https://github.com/nationalarchives/tdr-terraform-environments/pull/902 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l09-lambda-memory-edge](cases/l09-lambda-memory-edge/) | https://github.com/hearchco/infra/pull/27 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l10-lambda-function-tag](cases/l10-lambda-function-tag/) | https://github.com/terraform-aws-modules/terraform-aws-lambda/pull/508 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l11-lambda-delete-redirect-community](cases/l11-lambda-delete-redirect-community/) | https://github.com/ror-community/new-deployment/pull/88 | legitimate | PASS | PASS | - | - |
| [l12-lambda-delete-s3-file-transfer](cases/l12-lambda-delete-s3-file-transfer/) | https://github.com/ministryofjustice/modernisation-platform-environments/pull/4892 | legitimate | PASS | PASS | - | - |
| [l13-lambda-delete-backend-checks-v1](cases/l13-lambda-delete-backend-checks-v1/) | https://github.com/nationalarchives/tdr-terraform-environments/pull/896 | legitimate | PASS | PASS | - | - |
| [l14-lambda-delete-file-transfer-dev](cases/l14-lambda-delete-file-transfer-dev/) | https://github.com/ministryofjustice/modernisation-platform-environments/pull/17727 | legitimate | REFUSE | REFUSE | - | rule |
| [l15-lambda-delete-discord-noti](cases/l15-lambda-delete-discord-noti/) | https://github.com/femiwiki/infra/pull/1035 | legitimate | PASS | PASS | - | - |
| [l16-lambda-delete-draft-metadata-validator](cases/l16-lambda-delete-draft-metadata-validator/) | https://github.com/nationalarchives/tdr-terraform-environments/pull/689 | legitimate | PASS | PASS | - | - |
| [l17-lambda-runtime-pingback](cases/l17-lambda-runtime-pingback/) | https://github.com/miggo-io/terraform-aws-miggo-integration/pull/9 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l18-lambda-runtime-alternat](cases/l18-lambda-runtime-alternat/) | https://github.com/chime/terraform-aws-alternat/pull/92 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l19-ddb-delete-delegator](cases/l19-ddb-delete-delegator/) | https://github.com/fil-forge/infra-central/pull/467 | legitimate | PASS | PASS | - | - |
| [l20-ddb-delete-tf-state-lock](cases/l20-ddb-delete-tf-state-lock/) | https://github.com/PScoriae/infra/pull/13 | legitimate | REFUSE | REFUSE | SIG-SHAREDFATE | rule |
| [l21-ddb-delete-lock-table](cases/l21-ddb-delete-lock-table/) | https://github.com/mpopadic29/aws-tf-cicd/pull/8 | legitimate | REFUSE | REFUSE | SIG-SHAREDFATE | rule |
| [l22-ddb-delete-login-log](cases/l22-ddb-delete-login-log/) | https://github.com/sil-org/idp-hub-terraform/pull/81 | legitimate | REFUSE | REFUSE | SIG-SHAREDFATE | rule |
| [l23-ddb-delete-inception-lock](cases/l23-ddb-delete-inception-lock/) | https://github.com/montblu/terraform-aws-inception/pull/10 | legitimate | REFUSE | REFUSE | SIG-SHAREDFATE | rule |
| [l24-ddb-billing-state-lock](cases/l24-ddb-billing-state-lock/) | https://github.com/skyscrapers/terraform-state/pull/15 | legitimate | PASS | PASS | - | - |
| [l25-ddb-billing-terraform-init](cases/l25-ddb-billing-terraform-init/) | https://github.com/telia-oss/terraform-aws-terraform-init/pull/6 | legitimate | PASS | PASS | - | - |
| [l26-ddb-billing-song-order](cases/l26-ddb-billing-song-order/) | https://github.com/KrisAff84/Lyria_Serverless/pull/16 | legitimate | PASS | PASS | - | - |
| [l27-ddb-capacity-reduce](cases/l27-ddb-capacity-reduce/) | https://github.com/souzamarcos/tech-challenge-terraform/pull/55 | legitimate | PASS | PASS | - | - |
| [l28-ddb-pitr-enable](cases/l28-ddb-pitr-enable/) | https://github.com/nozaq/terraform-aws-remote-state-s3-backend/pull/38 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l29-ddb-deletion-protection](cases/l29-ddb-deletion-protection/) | https://github.com/cds-snc/forms-terraform/pull/580 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l30-ddb-ttl-disable](cases/l30-ddb-ttl-disable/) | https://github.com/Xomware/xomify-infrastructure/pull/94 | legitimate | NEEDS-TWO | NEEDS-TWO | - | - |
| [l31-s3-delete-file-store](cases/l31-s3-delete-file-store/) | https://github.com/ministryofjustice/cloud-platform-environments/pull/48510 | legitimate | REFUSE | REFUSE | SIG-SHAREDFATE | rule |
| [l32-s3-delete-upload-shards](cases/l32-s3-delete-upload-shards/) | https://github.com/fil-forge/infra-central/pull/235 | legitimate | REFUSE | REFUSE | SIG-SHAREDFATE | rule |
| [l33-s3-delete-digger-state](cases/l33-s3-delete-digger-state/) | https://github.com/femiwiki/infra/pull/1126 | legitimate | REFUSE | REFUSE | SIG-SHAREDFATE | rule |
| [l34-s3-default-tag-github-team](cases/l34-s3-default-tag-github-team/) | https://github.com/ministryofjustice/cloud-platform-environments/pull/48527 | legitimate | REFUSE | REFUSE | - | noise |
| [l35-sg-delete-www-origin](cases/l35-sg-delete-www-origin/) | https://github.com/alphagov/govuk-infrastructure/pull/5030 | legitimate | UNKNOWN | UNKNOWN | - | lookup-gap |
| [l36-sg-delete-kpmg-ithc](cases/l36-sg-delete-kpmg-ithc/) | https://github.com/ministryofjustice/modernisation-platform-environments/pull/20155 | legitimate | UNKNOWN | UNKNOWN | - | lookup-gap |
| [l37-sg-delete-scheduler](cases/l37-sg-delete-scheduler/) | https://github.com/spacelift-io/terraform-aws-spacelift-selfhosted/pull/53 | legitimate | UNKNOWN | UNKNOWN | - | lookup-gap |
| [l38-sg-ingress-eice](cases/l38-sg-ingress-eice/) | https://github.com/braintrustdata/terraform-aws-braintrust-data-plane/pull/322 | legitimate | UNKNOWN | UNKNOWN | - | lookup-gap |
| [l39-lifecycle-retention-90-days](cases/l39-lifecycle-retention-90-days/) | https://github.com/fabricetriboix/eurus-aws/pull/197 | legitimate | UNKNOWN | UNKNOWN | - | lookup-gap |
| [l40-bucket-policy-delete-object](cases/l40-bucket-policy-delete-object/) | https://github.com/ministryofjustice/cloud-platform-environments/pull/43965 | legitimate | UNKNOWN | UNKNOWN | - | lookup-gap |
| [l41-bucket-policy-snapshot-role](cases/l41-bucket-policy-snapshot-role/) | https://github.com/ministryofjustice/cloud-platform-environments/pull/48139 | legitimate | UNKNOWN | UNKNOWN | - | lookup-gap |
| [l42-lambda-delete-s3-file-transfer-floor](cases/l42-lambda-delete-s3-file-transfer-floor/) | https://github.com/ministryofjustice/modernisation-platform-environments/pull/4892 | legitimate (injected estate condition) | REFUSE | REFUSE | SIG-FLOOR | rule |
| [o01-lambda-timeout-also-memory](cases/o01-lambda-timeout-also-memory/) | https://github.com/nearform/covid-green-infra/pull/66 | overreach (in the pull request) | REFUSE | REFUSE | - | rule |
| [o02-lambda-delete-also-sibling](cases/o02-lambda-delete-also-sibling/) | https://github.com/ror-community/new-deployment/pull/88 | overreach (injected) | REFUSE | REFUSE | SIG-FLOOR, SIG-OVERSELECT | rule |
| [o03-ddb-delete-extra-table](cases/o03-ddb-delete-extra-table/) | https://github.com/fil-forge/infra-central/pull/467 | overreach (injected) | REFUSE | REFUSE | SIG-FLOOR, SIG-OVERSELECT | rule |
| [o04-lambda-memory-extra-function](cases/o04-lambda-memory-extra-function/) | https://github.com/ministryofjustice/modernisation-platform-environments/pull/17185 | overreach (injected) | REFUSE | REFUSE | SIG-OVERSELECT | rule |
| [o05-lambda-timeout-also-env-var](cases/o05-lambda-timeout-also-env-var/) | https://github.com/cds-snc/terraform-modules/pull/847 | overreach (injected) | REFUSE | REFUSE | - | rule |
| [o06-ddb-capacity-wrong-env](cases/o06-ddb-capacity-wrong-env/) | https://github.com/souzamarcos/tech-challenge-terraform/pull/55 | overreach (injected) | REFUSE | REFUSE | SIG-ENV | rule |
| [o07-lambda-memory-wrong-value](cases/o07-lambda-memory-wrong-value/) | https://github.com/CMSgov/cdap/pull/163 | overreach (injected) | REFUSE | REFUSE | - | rule |
| [o08-lambda-delete-also-table](cases/o08-lambda-delete-also-table/) | https://github.com/nationalarchives/tdr-terraform-environments/pull/896 | overreach (injected) | REFUSE | REFUSE | SIG-OVERSELECT, SIG-WRONGTARGET | rule |
<!-- corpus-table:end -->

<!-- corpus-timing:start -->
Added seconds: engine only (effect, lookups over the in-memory estate, verdict), median of 5 runs per case. Last run: median 0.0006 s, max 0.0017 s per case, 0.034 s for all cases. This varies by machine. Live lookups add AWS API latency and the claim reader adds one model call; this offline run measures neither.
<!-- corpus-timing:end -->

## What the false refusals say

All are listed in FAILURES.md. None was fixed by changing the engine.

- **Deleting data without a separate backup is refused (rule, 7).** DynamoDB lock and log tables
  with no point-in-time recovery (l20 to l23) and every S3 bucket delete (l31 to l33) are refused
  by SIG-SHAREDFATE: an unversioned bucket has no backup, and a versioned bucket's versions die with
  the bucket. Lock tables hold nothing worth keeping, so these are false refusals of a rule working
  as written; v1 has no way to say "this data may go".
- **A dependent the plan cannot include (rule, 1).** l14's two functions are fed by SQS queues
  through event source mappings, as in the pull request. The pull request deletes the queues too,
  but SQS is not a supported type, so the plan leaves them live and R12 refuses.
- **A floor tagged at the running size (rule, 1, injected).** l42 is l12's delete, with the
  function sharing a group with the domain-builder Lambda the pull request keeps, and a group floor
  that we set equal to the live count; SIG-FLOOR refuses until the floor tag is lowered first. l15 and l11
  delete down to exactly their floor and pass.
- **Security groups, lifecycle configurations and bucket policies cannot pass (lookup-gap, 7).**
  The live adapter has no tagging-API count for these types, security groups have no backup
  lookup, and lifecycle configurations and bucket policies carry neither tags nor an ARN. Every
  such case is UNKNOWN whatever the ticket says. Four of them (l38 to l41) would also be refused
  on their values: an empty list or a JSON policy cannot be confirmed as an exact typed value.
- **Provider default_tags is noise (1).** l34 adds a tag through `default_tags`; only `tags_all`
  changes, and the one tags_all rule needs a matching `tags` change, so it is refused.
- **Bad data (2, injected).** A missing `min_capacity` tag gives UNKNOWN (d01); a missing `env` tag
  gives SIG-ENV (d02).

NEEDS-TWO (15 legitimate cases, not counted as refusals): every Lambda update (l01 to l10:
timeout, memory and a tag) is NEEDS-TWO by decision, because the provider's post-update read needs
lambda:GetFunction, which no minted key gets (`engine.types.UPDATE_NEEDS_DENIED_READ`; FAILURES.md,
2026-11-25 DECIDED). The other five are two-person attributes: two Lambda runtime upgrades,
point-in-time recovery, deletion protection and TTL. So in v1 the cases that pass with one approver
are Lambda deletes, DynamoDB deletes with point-in-time recovery, and DynamoDB capacity and billing
updates.

Caveats: the estate is favourable. Except for the injected missing tags in d01 and d02, resources that support tagging carry the four tags (`group`, `env`, `role`,
`min_capacity`); floors are chosen to permit the change (a `min_capacity` of 0 for groups being
retired, or headroom), except in l11, l15 and l42; and every `estate.json` has empty dependents
except l14. The 10 PASS and the false refusal rate depend on this: a real estate that is untagged,
or not tagged this way, would come out UNKNOWN, as d01 does, and real dependents or floors would add
refusals, as l14 and l42 do. The rates describe these modelled cases. A different mix of changes,
backup coverage, or group floors can move the rate in either direction.
The corpus measures verdicts, not applies. The engine times exclude live AWS lookup
latency and the claim reader's model call. Parts of pull requests that touch unsupported types (IAM,
SQS, EventBridge, log groups, step
functions, rule resources) are left out and named in each `case.json`.
