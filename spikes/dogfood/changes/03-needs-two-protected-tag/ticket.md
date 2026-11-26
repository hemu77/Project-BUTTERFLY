# Change the role tag of canary table bf-dogfood-tbl-0 to reader

Set the role tag of the DynamoDB table bf-dogfood-tbl-0 (group dogfood-tbl, test) from worker to reader.

Deliberate refusal: role is a protected tag, so one author is not enough; the gate must not mint a key (NEEDS-TWO) and must log the outcome.
