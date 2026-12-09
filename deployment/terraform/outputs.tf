output "instance_id" {
  value = aws_instance.app.id
}

output "public_ipv4" {
  value = aws_eip.app.public_ip
}

output "data_volume_id" {
  value = aws_ebs_volume.data.id
}

output "cloud_dr_bucket" {
  value = aws_s3_bucket.backup.id
}

output "cloud_dr_prefix" {
  value = var.workload_prefix
}

output "runtime_role_arn" {
  value = aws_iam_role.app.arn
}

output "acceptance_verifier_role_arn" {
  value = aws_iam_role.verifier.arn
}

output "acceptance_prefix" {
  value = local.acceptance_prefix
}
