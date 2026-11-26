resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = "bf-eurus-logs"
  rule {
    id     = "cleanup"
    status = "Enabled"
    filter {}
    expiration {
      days = 365
    }
  }
}
resource "aws_s3_bucket_lifecycle_configuration" "state" {
  bucket = "bf-eurus-tf-state"
  rule {
    id     = "cleanup"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 365
    }
  }
}
