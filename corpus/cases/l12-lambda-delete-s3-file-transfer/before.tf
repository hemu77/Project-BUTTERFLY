resource "aws_lambda_function" "fn_0" {
  function_name = "bf-dpr-s3-file-transfer"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "java21"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-dpr-s3-file-transfer.zip"
  tags          = { group = "s3-file-transfer", env = "prod", role = "worker" }
}
