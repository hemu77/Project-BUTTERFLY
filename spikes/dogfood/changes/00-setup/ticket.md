# Create the dogfood canaries (outside Butterfly)

Create twelve canary Lambda functions bf-dogfood-fn-00..11 (group dogfood-fn), three canary DynamoDB tables bf-dogfood-tbl-0..2 with point-in-time recovery (group dogfood-tbl, note v1) and one canary security group bf-dogfood-sg-0 (group dogfood-sg), all env test, role worker, min_capacity 1. Creates are not in the v1 must tier, so this one apply is made by the administrator with a normal terraform apply, not through Butterfly.
