output "deploy_role_arn" {
  value = aws_iam_role.deploy.arn
}

output "plan_role_arn" {
  value = aws_iam_role.plan.arn
}

output "developer_role_arn" {
  value = aws_iam_role.developer.arn
}

output "boundary_policy_arn" {
  value = aws_iam_policy.boundary.arn
}

output "minter_identity_policy_arn" {
  value = aws_iam_policy.minter_identity.arn
}

output "minter_iam_role_arn" {
  value = one(aws_iam_role.minter_iam[*].arn)
}

output "boundary_policy_json" {
  value = aws_iam_policy.boundary.policy
}

output "minter_identity_policy_json" {
  value = aws_iam_policy.minter_identity.policy
}
