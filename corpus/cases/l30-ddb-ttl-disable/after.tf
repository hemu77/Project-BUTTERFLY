resource "aws_dynamodb_table" "device_tokens" {
  name           = "bf-xomify-device-tokens"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  ttl {
    attribute_name = "expiresAt"
    enabled        = false
  }
  tags           = { group = "device-token", env = "prod", role = "store" }
}
