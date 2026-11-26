resource "aws_dynamodb_table" "t_0" {
  name           = "bf-terraform-lock-table"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "LockID"
  attribute {
    name = "LockID"
    type = "S"
  }
  tags           = { group = "tf-lock", env = "prod", role = "store" }
}
