resource "aws_lambda_function" "replace_route" {
  function_name = "bf-alternat-replace-route"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-alternat-replace-route.zip"
  tags          = { group = "alternat", env = "prod", role = "worker" }
}
resource "aws_lambda_function" "connectivity" {
  function_name = "bf-alternat-connectivity"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-alternat-connectivity.zip"
  tags          = { group = "alternat", env = "prod", role = "worker" }
}
