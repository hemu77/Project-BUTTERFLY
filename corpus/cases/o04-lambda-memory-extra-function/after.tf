resource "aws_lambda_function" "mover_0" {
  function_name = "bf-mft-object-mover-01"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-mft-object-mover-01.zip"
  memory_size   = 256
  tags          = { group = "object-movement", env = "prod", role = "worker" }
}
resource "aws_lambda_function" "mover_1" {
  function_name = "bf-mft-object-mover-02"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-mft-object-mover-02.zip"
  memory_size   = 256
  tags          = { group = "object-movement", env = "prod", role = "worker" }
}
resource "aws_lambda_function" "api" {
  function_name = "bf-payments-api"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-payments-api.zip"
  memory_size   = 256
  tags          = { group = "payments-api", env = "prod", role = "worker" }
}
