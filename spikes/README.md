# spikes

Live experiments on real AWS that answer one question each. Every script that touches AWS needs an
explicit `I_APPROVE=...` value; offline tests stub AWS. Each folder's README records how it was run
and what it showed; raw logs are in `results/` here or under the repo's `results/live_*/`.

| Folder | Question | Tests |
|---|---|---|
| `spike_a/` | Can a real apply run under a plan-derived key from the trusted runner (`gate.py`)? | `tests/test_gate_session_name.py`, `tests/test_gate_assume_retry.py`, `tests/test_saved_plan_native.py` |
| `spike_b/` | Do AgentCore harness hooks and Gateway Cedar policies stop tool calls? | `tests/test_spike_b.py` |
| `spike_b2/` | Butterfly's review job running on the AgentCore managed harness | `tests/test_spike_b2.py` |
| `spike_c/` | Do Organizations SCPs bite in the member accounts? | `tests/test_spike_c.py` |
| `spike_aa/` | Does IAM Access Analyzer's formal check pass the honest minted policy and refuse widened ones? (live 2026-12-01, all 15 calls as expected (`results/live_2026-12-01/access_analyzer_checks.json`)) | `tests/test_spike_aa.py`, `tests/test_formal_check.py` |
| `dogfood/` | Real changes through the gate, logged in the Object Lock store and exported to `DOGFOOD.md` | `tests/test_dogfood.py`, `tests/test_dogfood_progress.py` |

Some tests run `terraform validate` on the spike Terraform; with Terraform but no cached AWS provider and no network they skip (set `TF_PLUGIN_CACHE_DIR` to a provider cache).
