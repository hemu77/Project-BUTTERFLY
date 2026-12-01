# engine

The comparison engine: turns a Terraform plan into its real effect and judges it against the
human's claim. Pure Python and deterministic; anything not understood fails closed (UNKNOWN or
REFUSE, never PASS). Shared types in `types.py` mirror the JSON Schemas in `contracts/`.

| File | Role |
|---|---|
| `scan.py` | Static scan of the Terraform source before any plan runs |
| `effect.py`, `pipeline.py` | Parse `terraform show -json` into an EffectSet |
| `attributes.py`, `claims.py` | Which changed attributes may be ignored or always need two people; exact attribute authorization |
| `identity.py`, `tagkeys.py` | Prior-state identity checks and protected tag-key spellings |
| `lookups.py` | Mandatory read-only lookups against live AWS (a failed lookup means UNKNOWN) |
| `signatures.py` | Named failure-pattern signatures (incl. `SIG-SELF`) |
| `comparator.py` | The verdict: PASS, REFUSE, NEEDS-TWO or UNKNOWN, with rule codes |

Tests: `python3 -m pytest -q tests/test_scan.py tests/test_effect.py tests/test_pipeline.py tests/test_attributes.py tests/test_exact_claims.py tests/test_identity_tagkeys.py tests/test_lookups.py tests/test_signatures.py tests/test_comparator.py`
