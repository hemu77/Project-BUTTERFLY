resource "aws_lambda_function" "nagware" {
  function_name = "bf-forms-nagware"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-forms-nagware.zip"
  memory_size   = 512
  tags          = { group = "nagware", env = "prod", role = "worker" }
}
