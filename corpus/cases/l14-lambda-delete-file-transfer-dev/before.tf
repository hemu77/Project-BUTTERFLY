resource "aws_lambda_function" "fn_0" {
  function_name = "bf-ihub-incoming-to-processing"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-ihub-incoming-to-processing.zip"
  tags          = { group = "file-transfer", env = "dev", role = "worker" }
}
resource "aws_lambda_function" "fn_1" {
  function_name = "bf-ihub-processing-to-post-scan"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-ihub-processing-to-post-scan.zip"
  tags          = { group = "file-transfer", env = "dev", role = "worker" }
}
