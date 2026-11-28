resource "aws_dynamodb_table" "queue" {
  name           = "bf-forms-reliability-queue"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  deletion_protection_enabled = true
  tags           = { group = "forms", env = "prod", role = "store" }
}
resource "aws_dynamodb_table" "vault" {
  name           = "bf-forms-vault"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  deletion_protection_enabled = true
  tags           = { group = "forms", env = "prod", role = "store" }
}
resource "aws_dynamodb_table" "audit" {
  name           = "bf-forms-audit-logs"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  deletion_protection_enabled = true
  tags           = { group = "forms", env = "prod", role = "store" }
}
