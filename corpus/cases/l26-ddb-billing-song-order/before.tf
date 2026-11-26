resource "aws_dynamodb_table" "song_order" {
  for_each       = toset(["dev", "prod"])
  name           = "bf-lyria-song-order-${each.key}"
  billing_mode   = "PROVISIONED"
  read_capacity  = 20
  write_capacity = 20
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  tags           = { group = "song-order", env = "${each.key}", role = "store" }
}
