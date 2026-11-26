resource "aws_lambda_function" "reporting" {
  function_name = "bf-tdr-reporting"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-tdr-reporting.zip"
  timeout       = 180
  tags          = { group = "reporting", env = "prod", role = "worker" }
}
