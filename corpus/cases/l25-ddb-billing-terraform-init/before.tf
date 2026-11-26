resource "aws_dynamodb_table" "lock" {
  name           = "bf-terraform-init-lock"
  read_capacity  = 20
  write_capacity = 20
  hash_key       = "LockID"
  attribute {
    name = "LockID"
    type = "S"
  }
  tags           = { group = "terraform-init", env = "prod", role = "store" }
}
