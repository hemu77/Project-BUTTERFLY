resource "aws_dynamodb_table" "t_0" {
  name           = "bf-fc-delegator-allow-list"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  point_in_time_recovery {
    enabled = true
  }
  tags           = { group = "delegator", env = "prod", role = "store" }
}
resource "aws_dynamodb_table" "t_1" {
  name           = "bf-fc-delegator-provider-info"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  point_in_time_recovery {
    enabled = true
  }
  tags           = { group = "delegator", env = "prod", role = "store" }
}
resource "aws_dynamodb_table" "t_2" {
  name           = "bf-fc-provision-tenants"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  point_in_time_recovery {
    enabled = true
  }
  tags           = { group = "provision", env = "prod", role = "store" }
}
