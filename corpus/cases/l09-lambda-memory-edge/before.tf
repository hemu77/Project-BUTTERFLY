resource "aws_lambda_function" "edge" {
  function_name = "bf-frontend-edge"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-frontend-edge.zip"
  memory_size   = 1769
  tags          = { group = "frontend-edge", env = "prod", role = "worker" }
}
