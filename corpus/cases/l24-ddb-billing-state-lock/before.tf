resource "aws_dynamodb_table" "lock" {
  name           = "bf-terraform-remote-state-lock"
  read_capacity  = 1
  write_capacity = 1
  hash_key       = "LockID"
  attribute {
    name = "LockID"
    type = "S"
  }
  tags           = { group = "state-lock", env = "prod", role = "store" }
}
