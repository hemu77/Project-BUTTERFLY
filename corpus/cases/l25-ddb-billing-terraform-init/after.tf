resource "aws_dynamodb_table" "lock" {
  name           = "bf-terraform-init-lock"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "LockID"
  attribute {
    name = "LockID"
    type = "S"
  }
  tags           = { group = "terraform-init", env = "prod", role = "store" }
}
