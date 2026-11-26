resource "aws_s3_bucket_policy" "p" {
  bucket = "bf-alfresco-os-snapshots"
  policy = jsonencode({"Version": "2012-10-17", "Statement": [{"Sid": "AllowBucketAccess", "Effect": "Allow", "Principal": {"AWS": ["arn:aws:iam::111122223333:role/bf-stage-snapshot", "arn:aws:iam::111122223333:role/bf-preprod-snapshot"]}, "Action": ["s3:GetObject", "s3:PutObject", "s3:ListBucket"], "Resource": ["arn:aws:s3:::bf-alfresco-os-snapshots", "arn:aws:s3:::bf-alfresco-os-snapshots/*"]}]})
}
