resource "aws_s3_bucket" "b" {
  bucket = "bf-intel-sanitise-dash"
  tags   = { group = "intel-dash", env = "dev", role = "data" }
}
