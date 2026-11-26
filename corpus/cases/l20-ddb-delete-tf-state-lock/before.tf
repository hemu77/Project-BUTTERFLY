resource "aws_dynamodb_table" "t_0" {
  name           = "bf-tf-state-lock"
  billing_mode   = "PROVISIONED"
  read_capacity  = 1
  write_capacity = 1
  hash_key       = "LockID"
  attribute {
    name = "LockID"
    type = "S"
  }
  tags           = { group = "tf-lock", env = "prod", role = "store" }
}
