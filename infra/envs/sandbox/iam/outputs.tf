output "deploy_role_arn" {
  value = module.iam_workload.deploy_role_arn
}

output "plan_role_arn" {
  value = module.iam_workload.plan_role_arn
}

output "developer_role_arn" {
  value = module.iam_workload.developer_role_arn
}

output "boundary_policy_arn" {
  value = module.iam_workload.boundary_policy_arn
}

output "minter_iam_role_arn" {
  value = module.iam_workload.minter_iam_role_arn
}

output "estate_lambda_exec_role_arn" {
  value = aws_iam_role.estate_lambda_exec.arn
}

output "backend_role_arn" {
  value = module.iam_workload.backend_role_arn
}
