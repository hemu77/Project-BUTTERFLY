resource "aws_s3_bucket" "b" {
  bucket = "bf-laa-payments-file-store"
  tags   = { group = "file-store", env = "prod", role = "data" }
}
