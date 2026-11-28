resource "aws_dynamodb_table" "lock" {
  name           = "bf-terraform-remote-state-lock"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "LockID"
  attribute {
    name = "LockID"
    type = "S"
  }
  tags           = { group = "state-lock", env = "prod", role = "store" }
}
