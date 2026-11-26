resource "aws_dynamodb_table" "orders" {
  name           = "bf-tech-challenge-orders-prod"
  read_capacity  = 2
  write_capacity = 2
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  tags           = { group = "orders", env = "prod", role = "store" }
}
