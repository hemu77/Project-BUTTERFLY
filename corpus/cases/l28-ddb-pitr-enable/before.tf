resource "aws_dynamodb_table" "lock" {
  name           = "bf-tf-remote-state-lock"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "LockID"
  attribute {
    name = "LockID"
    type = "S"
  }
  tags           = { group = "remote-state", env = "prod", role = "store" }
}
