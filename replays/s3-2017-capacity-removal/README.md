# s3-2017-capacity-removal

A miniature modelled on the Amazon S3 service disruption in us-east-1 on 28 February 2017.
It is not a reproduction, and it does not claim anything about what Butterfly would have done
in the real event.

Source: AWS, "Summary of the Amazon S3 Service Disruption in the Northern Virginia (US-EAST-1)
Region", https://aws.amazon.com/message/41926/

## What happened (from the source)
While debugging a slow billing system, an engineer ran an established playbook command meant to
remove a small number of servers from one S3 subsystem used by the billing process. AWS says one
of the command's inputs was entered incorrectly and a larger set of servers was removed than
intended. The removed servers supported the index subsystem and the placement subsystem. Both had
to be fully restarted. Afterwards AWS changed the tool to remove capacity more slowly and to stop
removal that would take any subsystem below its minimum required capacity.

## The ticket
`ticket.json`: "Remove 2 Lambda functions from group billing in prod." The claim a careful reader
extracts is `delete aws_lambda_function`, selector `billing`, `max_count 2`, env `prod`, no
attributes. The test passes this claim through the claim reader's grounding checks.

## What the plan does
`plan.json` is `terraform show -json` of a saved plan that deletes 8 Lambda functions: the 2
billing workers, 4 of the 6 `index` workers and 2 of the 4 `placement` workers. This stands in for
the mistyped input. `estate.json` gives the live counts and floors from the mandatory lookups:
billing 6 (min 2), index 6 (min 4), placement 4 (min 3).

## Expected verdict
REFUSE with SIG-OVERSELECT (8 changes against a claimed maximum of 2, groups index and placement
not claimed) and SIG-FLOOR (index would keep 2 of a minimum 4, placement 2 of a minimum 3).

## Fix
`fix.plan.json` deletes only `billing-00` and `billing-01`. Billing keeps 4 of a minimum 2. The
re-check passes on the session-policy path.
