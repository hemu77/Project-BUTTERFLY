resource "aws_lambda_function" "pingback" {
  function_name = "bf-miggo-pingback"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-miggo-pingback.zip"
  tags          = { group = "pingback", env = "prod", role = "worker" }
}
