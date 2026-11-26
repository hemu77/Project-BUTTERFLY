resource "aws_s3_bucket_policy" "p" {
  bucket = "bf-copilot-credits"
  policy = jsonencode({"Version": "2012-10-17", "Statement": [{"Sid": "AllowBucketAccess", "Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::111122223333:role/bf-airflow"]}, "Action": ["s3:PutObject", "s3:ListBucket", "s3:GetObject", "s3:DeleteObject"], "Resource": ["arn:aws:s3:::bf-copilot-credits", "arn:aws:s3:::bf-copilot-credits/*"]}]})
}
