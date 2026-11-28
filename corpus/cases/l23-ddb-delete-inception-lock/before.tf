resource "aws_dynamodb_table" "t_0" {
  name           = "bf-inception-lock"
  read_capacity  = 1
  write_capacity = 1
  hash_key       = "LockID"
  attribute {
    name = "LockID"
    type = "S"
  }
  tags           = { group = "inception", env = "prod", role = "store" }
}
