resource "aws_lambda_function" "core" {
  function_name = "bf-core-services-fn"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-core-services-fn.zip"
  tags          = { group = "core-services", env = "prod", role = "worker", Terraform = "true", Language = "python" }
}
