resource "aws_s3_bucket" "b" {
  bucket = "bf-sprue-upload-shards"
  tags   = { group = "upload-shards", env = "prod", role = "data" }
}
