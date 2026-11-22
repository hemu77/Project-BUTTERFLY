terraform {
  backend "s3" {
    bucket = "tfstate"
    key    = "sandbox"
    region = "us-east-1"
  }
}
