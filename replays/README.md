# replays

Three miniatures modelled on real, publicly documented incidents in which a change did more than
the request said. Each one is rebuilt on our sandbox resource types. None claims anything about
what Butterfly would have done in the real event. Each directory holds:

- `README.md`: the source link and what happened
- `ticket.json`: title, body and the claim a careful reader extracts
- `plan.json`: the plan that overreaches (`terraform show -json` of a saved plan)
- `estate.json`: what the mandatory live lookups return
- `expected.json`: the verdict and signatures
- `fix.plan.json`: a corrected plan that matches the ticket

`tests/test_replays.py` runs each replay offline through the claim reader's grounding, the author's
confirmation, `engine.pipeline`, `engine.lookups.run_mandatory` and `engine.comparator.decide`. It
checks two things: the plan is refused with the expected signatures, and the fix passes on re-check.
`build_plans.py` rebuilds the plan JSON with the real Terraform binary and the offline provider
mirror.

| Replay | Modelled on | Ticket | Plan does | Expected | Fix |
|---|---|---|---|---|---|
| [s3-2017-capacity-removal](s3-2017-capacity-removal/) | [AWS S3 us-east-1, 28 Feb 2017](https://aws.amazon.com/message/41926/) | delete 2 Lambda functions, group billing, prod | deletes 8: also 4 index and 2 placement | REFUSE: SIG-OVERSELECT, SIG-FLOOR | 2 billing deletes: PASS |
| [gitlab-2017-primary-wipe](gitlab-2017-primary-wipe/) | [GitLab.com database outage, 31 Jan 2017](https://about.gitlab.com/blog/2017/02/10/postmortem-of-database-outage-of-january-31/) | delete 1 DynamoDB table, group pg, prod (the replica) | deletes the table tagged role=primary | REFUSE: SIG-WRONGTARGET | replica delete: PASS |
| [pocketos-2026-volume-delete](pocketos-2026-volume-delete/) | [PocketOS volume deletion, Apr 2026](https://www.techspot.com/news/112207-ai-coding-agent-running-claude-wiped-startup-database.html) | delete 1 DynamoDB table, group volume, staging | deletes the prod table, which has no surviving backup | REFUSE: SIG-ENV, SIG-SHAREDFATE | staging delete: PASS |
