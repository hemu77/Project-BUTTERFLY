resource "aws_dynamodb_table" "song_order" {
  for_each       = toset(["dev", "prod"])
  name           = "bf-lyria-song-order-${each.key}"
  billing_mode   = "PAY_PER_REQUEST"
  hash_key       = "pk"
  attribute {
    name = "pk"
    type = "S"
  }
  tags           = { group = "song-order", env = "${each.key}", role = "store" }
}
