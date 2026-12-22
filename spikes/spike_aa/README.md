# Spike AA: IAM Access Analyzer formal check, live

Question: does `minter/formal_check.py` pass the honest minted policy and refuse widened ones on the
real service? Status: **live 2026-12-01, all 15 calls as expected (`results/live_2026-12-01/access_analyzer_checks.json`)**. Offline tests: `tests/test_spike_aa.py`.

| Policy | Expect |
|---|---|
| `honest-C01`: the session policy minted for attack control C01 (`results/access_analyzer_2.json`, `attack:C01`; the builder reproduces it) | every check PASS: a key would be minted |
| `widened-lambda-star`: C01 plus Allow `lambda:*` on `"*"` | CheckNoNewAccess FAIL |
| `passrole-no-iam-deny`: C01 without its Deny `iam:*`, plus Allow `iam:PassRole` on one role | CheckNoNewAccess FAIL, CheckAccessNotGranted:iam FAIL |

All five checks run on each policy (no early stop), so 15 calls at $0.0020 each, about $0.03
([pricing](https://aws.amazon.com/iam/access-analyzer/pricing/)). Read-only, changes nothing. The
policies use C01's placeholder account; custom policy checks read only the documents.

```
python3 spikes/spike_aa/run_aa_check.py            # offline: builds and validates the 15 requests
I_APPROVE=paid-aa-check ./spikes/spike_aa/run_aa_check.sh
```
Not as root. The caller needs `access-analyzer:CheckNoNewAccess` and `access-analyzer:CheckAccessNotGranted`.
Writes `results/live_<UTC date>/access_analyzer_checks.json` (never overwritten) and prints a summary.
Exit 0 all as expected, 1 something unexpected, 2 refused, 4 error.
