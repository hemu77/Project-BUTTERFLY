resource "aws_dynamodb_table" "t_0" {
  name           = "bf-idp-hub-user-log"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "ID"
  attribute {
    name = "ID"
    type = "S"
  }
  ttl {
    attribute_name = "ExpiresAt"
    enabled        = true
  }
  tags           = { group = "login-log", env = "prod", role = "store" }
}
