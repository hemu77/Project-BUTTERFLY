resource "aws_lambda_function" "fn_0" {
  function_name = "bf-tdr-antivirus"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-tdr-antivirus.zip"
  tags          = { group = "backend-checks-v1", env = "prod", role = "worker" }
}
resource "aws_lambda_function" "fn_1" {
  function_name = "bf-tdr-checksum"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-tdr-checksum.zip"
  tags          = { group = "backend-checks-v1", env = "prod", role = "worker" }
}
resource "aws_lambda_function" "fn_2" {
  function_name = "bf-tdr-file-format"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-tdr-file-format.zip"
  tags          = { group = "backend-checks-v1", env = "prod", role = "worker" }
}
resource "aws_dynamodb_table" "results" {
  name           = "bf-tdr-backend-checks-results"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  point_in_time_recovery {
    enabled = true
  }
  tags           = { group = "backend-checks-v1", env = "prod", role = "store" }
}
