resource "aws_lambda_function" "payment_load" {
  function_name = "bf-ccms-payment-load"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-ccms-payment-load.zip"
  timeout       = 900
  tags          = { group = "payment-load", env = "prod", role = "worker" }
}
