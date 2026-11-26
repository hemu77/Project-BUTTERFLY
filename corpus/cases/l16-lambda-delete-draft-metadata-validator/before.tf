resource "aws_lambda_function" "fn_0" {
  function_name = "bf-tdr-draft-metadata-validator"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-tdr-draft-metadata-validator.zip"
  tags          = { group = "draft-metadata-validator", env = "prod", role = "worker" }
}
