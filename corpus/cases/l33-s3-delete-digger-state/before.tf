resource "aws_s3_bucket" "b" {
  bucket = "bf-femiwiki-digger-state"
  tags   = { group = "digger", env = "prod", role = "data" }
}
