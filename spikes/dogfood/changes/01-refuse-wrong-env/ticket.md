# Delete canary function bf-dogfood-fn-11 in prod

Delete the Lambda function bf-dogfood-fn-11 (group dogfood-fn) in the prod environment.

Deliberate refusal: the function is tagged env=test, so the gate must refuse (SIG-ENV) and log REFUSE.
