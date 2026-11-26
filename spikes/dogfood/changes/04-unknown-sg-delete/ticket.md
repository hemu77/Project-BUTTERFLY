# Delete canary security group bf-dogfood-sg-0

Delete the security group bf-dogfood-sg-0 (group dogfood-sg) in test.

Deliberate refusal: Butterfly has no backup lookup for security groups, so a delete cannot be checked; the gate must refuse (UNKNOWN) and log it. The security group is removed at teardown, outside Butterfly.
