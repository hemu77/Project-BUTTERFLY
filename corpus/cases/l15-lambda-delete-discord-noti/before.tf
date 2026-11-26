resource "aws_lambda_function" "fn_0" {
  function_name = "bf-discord-noti"
  role          = "arn:aws:iam::111122223333:role/bf-sandbox-lambda-exec"
  handler       = "index.handler"
  runtime       = "python3.12"
  s3_bucket     = "bf-artifacts"
  s3_key        = "bf-discord-noti.zip"
  tags          = { group = "discord-noti", env = "prod", role = "worker" }
}
