resource "aws_s3_bucket" "x" {
  ami = "ami-12345678"
  provisioner "local-exec" {
    command = "id"
  }
}
