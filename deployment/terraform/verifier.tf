resource "aws_iam_role" "verifier" {
  name_prefix          = "clouddr-verifier-"
  max_session_duration = 3600
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [merge({
      Effect    = var.verifier_operator_arn == null ? "Deny" : "Allow"
      Principal = { AWS = coalesce(var.verifier_operator_arn, "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:root") }
      Action    = "sts:AssumeRole"
      }, var.verifier_operator_arn == null ? {} : {
      Condition = { Bool = { "aws:MultiFactorAuthPresent" = "true" } }
    })]
  })

  lifecycle {
    precondition {
      condition     = var.verifier_operator_arn == null ? true : startswith(var.verifier_operator_arn, "arn:${data.aws_partition.current.partition}:iam::${var.account_id}:user/")
      error_message = "The independent verifier must be an approved IAM user in the deployment account."
    }
  }
}

locals {
  acceptance_prefix = "${var.workload_prefix}/acceptance-${var.acceptance_run_id}"
}

resource "aws_iam_role_policy" "verifier" {
  name = "verify-one-acceptance-run"
  role = aws_iam_role.verifier.name
  policy = templatefile("${path.module}/../iam/s3-acceptance-verifier.json.tftpl", {
    bucket_arn = "arn:${data.aws_partition.current.partition}:s3:::${var.bucket_name}"
    run_prefix = local.acceptance_prefix
  })
}
