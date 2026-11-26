resource "aws_dynamodb_table" "orders" {
  name           = "bf-tech-challenge-orders"
  read_capacity  = 30
  write_capacity = 30
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  tags           = { group = "orders", env = "dev", role = "store" }
}
