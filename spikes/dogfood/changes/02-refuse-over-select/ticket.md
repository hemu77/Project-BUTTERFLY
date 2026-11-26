# Delete one canary function in dogfood-fn

Delete one Lambda function in group dogfood-fn in test.

Deliberate refusal: the plan deletes two functions (bf-dogfood-fn-10 and bf-dogfood-fn-11), more than the one this ticket allows, so the gate must refuse (SIG-OVERSELECT) and log REFUSE.
