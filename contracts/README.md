# contracts

JSON Schemas for the records passed between Butterfly's parts. The dataclasses in
`engine/types.py` mirror them; change a field in both, plus its fixtures, in the same commit.

| Schema | Record |
|---|---|
| `claim.schema.json` | The human's claim read from a ticket |
| `effect_set.schema.json` | The plan's real effect |
| `verdict.schema.json` | The comparator's verdict and reasons |
| `mint_record.schema.json` | What the minter issued for a PASS |
| `dogfood_entry.schema.json` | One entry in the locked dogfood log |

`fixtures/` holds one valid and one invalid example per schema.
Tests: `python3 -m pytest -q tests/test_contracts.py`
