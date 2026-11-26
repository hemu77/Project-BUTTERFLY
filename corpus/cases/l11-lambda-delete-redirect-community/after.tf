resource "aws_lambda_function" "fn_keep" {
  function_name = "bf-redirect-runner"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "nodejs18.x"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-redirect-runner.zip"
  tags          = { group = "redirect", env = "prod", role = "worker" }
}
