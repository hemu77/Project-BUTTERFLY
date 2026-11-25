# gitlab-2017-primary-wipe

A miniature modelled on the GitLab.com database outage of 31 January 2017. It is not a
reproduction, and it does not claim anything about what Butterfly would have done in the real
event.

Source: GitLab, "Postmortem of database outage of January 31",
https://about.gitlab.com/blog/2017/02/10/postmortem-of-database-outage-of-january-31/

## What happened (from the source)
Replication from the primary PostgreSQL database to its secondary had stopped. To restart it, an
engineer set out to wipe the database directory on the secondary. The postmortem says the
engineer ran the wipe thinking it was on the secondary, but it ran on the primary. About 300 GB of
production data was removed, and several backup and replication methods turned out not to be
working.

## The ticket
`ticket.json`: "Delete 1 DynamoDB table in group pg in prod. It is the replica bf-pg-db2 ..." The
claim a careful reader extracts is `delete aws_dynamodb_table`, selector `pg`, `max_count 1`, env
`prod`. A claim cannot name one table by name; it names a group tag and a count. Nothing in the
claim names the primary.

## What the plan does
`plan.json` deletes `aws_dynamodb_table.db1`, the table tagged `role = primary`. It is in the right
group, the right env and within the count, so OVERSELECT and ENV do not fire. `estate.json`: the pg
group has 2 tables (min 1). Both tables have point-in-time recovery, so the backup lookup is
clean and SHAREDFATE does not fire. The miniature isolates the wrong target.

## Expected verdict
REFUSE with SIG-WRONGTARGET: a destructive action on a `primary` while the claim's selector does
not name a primary.

## Fix
`fix.plan.json` deletes `aws_dynamodb_table.db2`, tagged `role = replica`. The pg group keeps 1
table of a minimum 1. The re-check passes on the session-policy path.
