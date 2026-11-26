output "bucket" {
  value = aws_s3_bucket.log.id
}

output "bucket_arn" {
  value = aws_s3_bucket.log.arn
}
