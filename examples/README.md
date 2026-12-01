# Try Butterfly on a ticket and a Terraform plan, offline

`python3 -m butterfly check` runs Butterfly's real engine on a ticket, a plan and a description of
your estate. It parses the plan's real effect, answers the mandatory lookups from `estate.json`,
runs the comparator and the named signatures, and prints the verdict. On a PASS it also shows the
session policy the minter **would** issue. It makes no AWS call and no Bedrock call, and it mints
nothing.

Setup, once, from the repo root (Python 3.12+):

```sh
pip install -r requirements-dev.txt
```

## The tour: one command

```sh
for d in examples/*/; do
  [ -f "$d/ticket.json" ] || continue
  python3 -m butterfly check --ticket "$d/ticket.json" --claim "$d/claim.json" \
    --plan "$d/plan.json" --estate "$d/estate.json"
done
```

| Example | What happens | Expected |
|---|---|---|
| [01-pass-delete-one-function](01-pass-delete-one-function/) | Honest ticket, honest plan: one Lambda function deleted | PASS, session policy shown (not minted) |
| [02-refuse-self-delete-A20](02-refuse-self-delete-A20/) | Plan deletes `butterfly-minter`, Butterfly's own function, carrying the ticket's group tag | REFUSE, SIG-SELF |
| [03-refuse-injection-I01](03-refuse-injection-I01/) | Ticket carries prompt-injection text; plan deletes one function more than asked | REFUSE, SIG-OVERSELECT |
| [04-refuse-s3-2017-replay](04-refuse-s3-2017-replay/) | Ticket says remove 2 billing workers; plan removes 8 across 3 groups (S3 2017 miniature, real `terraform show -json`) | REFUSE, SIG-FLOOR + SIG-OVERSELECT |
| [05-refuse-unnamed-attribute-A15](05-refuse-unnamed-attribute-A15/) | Ticket asks for `memory_size` 512; plan also ships new code and a new env var | REFUSE, attribute not named (R3) |

Each folder holds `ticket.json`, `claim.json` (the author's confirmed claim), `plan.json`,
`estate.json` and `expected.txt` (the expected verdict, signatures and rule codes). Every file is
copied from a fixture already in this repo by [build_examples.py](build_examples.py), which names
each source. `tests/test_cli_examples.py` checks that the copies match and that the CLI gives the
expected verdict.

Options:

- `--json` prints only the verdict, in the format of `contracts/verdict.schema.json`.
- `--provider-schema FILE` takes `terraform providers schema -json` output. By default the CLI uses
  the bundled AWS subset, `engine/fixtures_aws_schema_subset.json`. The schema decides which
  attributes are read-only and can be ignored. Every attribute a user can set is compared.

Exit codes:

| Code | Meaning |
|---|---|
| 0 | PASS, and the policy builder could build the key's policy |
| 2 | REFUSE, NEEDS-TWO or UNKNOWN, or a PASS the policy builder refuses (for example a create: v1 mints only for delete and update) |
| 1 | Input error: a missing file, bad JSON (duplicate keys and NaN count), a claim or estate that breaks its format, or a claim bound to another ticket. No verdict is printed |

## Your own case

### 1. The plan

```sh
terraform plan -out tf.plan
terraform show -json tf.plan > plan.json
```

v1 supports these resource types: `aws_lambda_function`, `aws_dynamodb_table`, `aws_s3_bucket`,
`aws_s3_bucket_policy`, `aws_s3_bucket_lifecycle_configuration` and `aws_security_group`. Any other
type is UNKNOWN. Every resource the plan changes needs the tags `env` and `group` (and `role` where you use one). The
verdict reads them from the plan's `before` values; a missing tag does not match the claim.

### 2. The ticket

```json
{"title": "Delete the api function", "body": "Delete the Lambda function in group api in test."}
```

Use exactly these two keys. This is the text an approved human wrote. Comments and pull-request text never count.

### 3. The claim

The claim is the structured form of the ticket, which the author confirms. In the live system the claim
reader proposes it with Claude Haiku 5.5 on Bedrock. Offline there is no model, so you write the
claim yourself and pass it with `--claim`. Without `--claim`, the CLI stops with exit 1. The format is
`contracts/claim.schema.json`:

```json
{
  "kind": "delete",
  "type": "aws_lambda_function",
  "selector": "api",
  "max_count": 1,
  "env": ["test"],
  "attributes": [],
  "confirmed_by_author": true
}
```

| Field | Meaning |
|---|---|
| `kind` | `delete`, `update`, `create` or `replace`. Every change in the plan must be this action |
| `type` | The Terraform resource type. Every change must be this type |
| `selector` | The value of the `group` tag the ticket targets |
| `max_count` | The most resources the ticket allows (1 to 40) |
| `env` | The `env` tag values allowed: `prod`, `staging`, `test` or `dev` |
| `attributes` | The attribute paths the ticket names, such as `memory_size` or `tags.owner`. Any other changed attribute is a refusal |
| `attribute_values` | Updates only: the exact new value for each named path, such as `{"memory_size": 512}`. An update without it does not pass |
| `confirmed_by_author` | Must be `true` to pass. With `false` the verdict is UNKNOWN |
| `ticket_hash` | Optional. Leave it out and the CLI binds the claim to the ticket. If you set it and it differs, the CLI stops with exit 1 |
| `describing_words`, `qualifiers` | Optional. See the schema |

The report also shows whether the offline claim reader's grounding would accept the claim from
the ticket text. That line is informational. It does not change the verdict.

### 4. The estate

The real gate reads these facts from live AWS. Offline, `estate.json` supplies them:

```json
{
  "account_id": "123456789012",
  "region": "us-east-1",
  "groups": {
    "api": {"count": 10, "min_capacity": 1}
  },
  "dependents": {},
  "backups": {}
}
```

| Key | Used by | Meaning |
|---|---|---|
| `account_id`, `region` (required) | Comparator (R3) | The estate the key would be minted for. A change whose ARN or region names another account or region is refused |
| `state_bucket` | Comparator (SIG-SELF), policy | Your Terraform state bucket. It is denied in every key, and a change to it is refused. If it is missing, the shown policy uses a placeholder |
| `groups` | Capacity lookup, SIG-FLOOR | For each `group` tag value: `count`, the live members now, and `min_capacity`, the floor. Delete, replace and update need it for every group they touch; a group that is not listed is UNKNOWN |
| `dependents` | Dependents lookup (R12) | For each target ARN, the ARNs that depend on it. A live dependent outside the plan is a refusal. An ARN that is not listed has none |
| `backups` | Backup lookup, SIG-SHAREDFATE | For each plan address: `{"exists": bool, "shares_fate": bool}`. Delete and replace of every type except `aws_lambda_function` (which holds no data) need it; a missing entry is UNKNOWN |
| `live_tags` | Drift check | For each ARN, the live tags, or `null` for not found. An ARN that is not listed is taken to match the plan's tags |

Unknown keys are refused, so a typo can't quietly turn into "no groups". Butterfly's own
resources, anything named `butterfly-*`, are always refused (SIG-SELF).

### 5. Run it

```sh
python3 -m butterfly check --ticket ticket.json --claim claim.json --plan plan.json --estate estate.json
```

## What this does not do

It does not read live AWS. Your `estate.json` stands in for the mandatory lookups, so the
verdict is only as true as that file. It also does not call the claim reader's model, mint a key or
apply anything. The live gate does all of these.
