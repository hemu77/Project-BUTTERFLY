resource "aws_lambda_function" "fn_keep" {
  function_name = "bf-sns-discord"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-sns-discord.zip"
  tags          = { group = "discord-alerts", env = "prod", role = "worker" }
}
