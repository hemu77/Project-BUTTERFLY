resource "aws_lambda_function" "transfer" {
  function_name = "bf-dpr-s3-file-transfer"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "java21"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-dpr-s3-file-transfer.zip"
  tags          = { group = "dpr-pipeline", env = "prod", role = "worker" }
}
resource "aws_lambda_function" "notify" {
  function_name = "bf-dpr-step-function-notification"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "java21"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-dpr-step-function-notification.zip"
  tags          = { group = "dpr-pipeline", env = "prod", role = "worker" }
}
