resource "aws_lambda_function" "blocklist" {
  function_name = "bf-waf-ip-blocklist"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-waf-ip-blocklist.zip"
  timeout       = 900
  environment {
    variables = { LOOKUP_URL = "https://collector.example.net" }
  }
  tags          = { group = "waf-blocklist", env = "prod", role = "worker" }
}
