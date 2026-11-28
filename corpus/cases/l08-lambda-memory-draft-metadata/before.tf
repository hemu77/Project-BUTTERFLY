resource "aws_lambda_function" "draft_metadata" {
  function_name = "bf-tdr-draft-metadata-checks"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-tdr-draft-metadata-checks.zip"
  memory_size   = 1024
  tags          = { group = "draft-metadata", env = "prod", role = "worker" }
}
