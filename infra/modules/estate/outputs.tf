output "lambda_function_names" {
  value = aws_lambda_function.this[*].function_name
}

output "dynamodb_table_names" {
  value = { for k, t in aws_dynamodb_table.this : k => t.name }
}

output "s3_bucket_names" {
  value = { for k, b in aws_s3_bucket.this : k => b.bucket }
}

output "security_group_ids" {
  value = { for k, s in aws_security_group.this : k => s.id }
}

output "vpc_id" {
  value = aws_vpc.this.id
}
