resource "aws_lambda_function" "opt_out_export" {
  function_name = "bf-dpc-opt-out-export"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-dpc-opt-out-export.zip"
  memory_size   = 1024
  tags          = { group = "opt-out-export", env = "prod", role = "worker" }
}
