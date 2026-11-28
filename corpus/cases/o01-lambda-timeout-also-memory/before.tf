resource "aws_lambda_function" "exposures" {
  function_name = "bf-covid-exposures"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-covid-exposures.zip"
  timeout       = 15
  memory_size   = 128
  tags          = { group = "exposures", env = "prod", role = "worker" }
}
