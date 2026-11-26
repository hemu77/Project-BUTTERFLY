# Delete canary table bf-dogfood-tbl-0

Delete the DynamoDB table bf-dogfood-tbl-0 (group dogfood-tbl) in test, as part of tearing down the dogfood canaries. It holds no data; point-in-time recovery keeps a system backup. bf-dogfood-tbl-1 stays: it is the group's floor (min_capacity 1).
