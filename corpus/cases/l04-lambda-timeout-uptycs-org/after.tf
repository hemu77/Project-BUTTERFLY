resource "aws_lambda_function" "org_integration" {
  function_name = "bf-org-integration"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-org-integration.zip"
  timeout       = 10
  tags          = { group = "org-integration", env = "prod", role = "worker" }
}
