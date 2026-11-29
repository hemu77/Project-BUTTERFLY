# Spike A live results (AWS CloudShell, us-east-1, 2026-11-22/23)

Run as the IAM Identity Center user `operator` (AdministratorAccess), never root. Every
plan-derived key came from the trusted runner (`gate.py` -> `minter.runner.Runner`).
Raw JSON records stay in CloudShell under `~/bf/spikes/spike_a/results/`.

| Step | What | Result |
|---|---|---|
| 01 | Setup: estate, IAM lockdown, canary data | done |
| 03 delete | 1 Lambda delete, session policy 1,085 chars | applied. First attempt REFUSED by SIG-WRONGTARGET because the fixture tagged every function `role=primary` (correct refusal; fixture retagged `worker`) |
| 03 update | fn-0 timeout 3 -> 5, session policy 1,098 chars | change landed in AWS; Terraform's post-update wait got 403 on `lambda:GetFunction` (denied by design). Open decision, see FAILURES.md |
| 03 create | new DynamoDB table | REFUSED (verdict REFUSE, 27 reasons) |
| 03 replace | table hash key change | REFUSED (verdict UNKNOWN, 15 reasons) |
| 04 | update key outside its plan | 12/12 PASS |
| 05 | data reads: deploy key, plan role, developer role | 26/26 PASS |
| 06 | 20 Lambda deletes under a runner-issued per-change role | applied; role deleted afterwards; 0 bulk functions and 0 change roles left |
| 07 | protected tag keys on Lambda, DynamoDB, S3, security group | 29/29 PASS (after the harness fix below) |
| 08 | boundary and trust negatives | 21/21 PASS (after the harness fix below) |
| 99 | teardown | not run yet: estate kept for debugging (about $0.40/month, mostly the canary secret) |

Harness bug found live (FAILURES.md 2026-11-22): the first 07 run used the operator's own
credentials after a failed role assumption and changed real protected tags; they were
restored with a tag-only Terraform apply and the helpers now fail closed.

## Re-run on 2026-11-29 (after the estate reset, FAILURES.md 2026-11-28)

Records: `applies.json`; raw logs in `results/live_2026-11-29/`. `data_reads.json` holds 54 records: 22 from an earlier pass at 01:08Z, then the 32 of this run.

| Step | What | Result |
|---|---|---|
| 03 delete | 1 Lambda delete, session policy 1,271 chars | applied (`spike_a_delete2.log`) |
| 03 update | Lambda fn-0 update | refused by the runner, verdict NEEDS-TWO (R6: needs `lambda:GetFunction` read-back), as decided in FAILURES.md 2026-11-25 (`spike_a_update2.log`) |
| 03 update_table | DynamoDB `table_class` change, session policy 1,344 chars | applied (`spike_a_update_table.log`) |
| 05 | data reads incl. PartiQL SELECT and TransactGetItems: deploy key, plan role, developer role | 32/32 denied: 30 data-read probes and 2 write probes (`lambda:UpdateFunctionConfiguration`) (`spike_a_05_data_reads2.log`) |
