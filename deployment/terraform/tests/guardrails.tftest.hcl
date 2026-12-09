mock_provider "aws" {
  mock_data "aws_partition" {
    defaults = { partition = "aws" }
  }
}

variables {
  account_id            = "000000000000"
  availability_zone     = "us-east-1a"
  ubuntu_ami_id         = "ami-00000000000000000"
  bucket_name           = "clouddr-offline-config-test"
  https_client_cidrs    = ["192.0.2.50/32"]
  verifier_operator_arn = "arn:aws:iam::000000000000:user/mock-verifier"
  acceptance_run_id     = "1234567890abcdef"
}

run "secure_demo_defaults" {
  command = plan

  assert {
    condition = (
      aws_instance.app.metadata_options[0].http_tokens == "required" &&
      aws_instance.app.metadata_options[0].http_put_response_hop_limit == 1 &&
      !aws_instance.app.associate_public_ip_address && var.bootstrap_key_name == null &&
      aws_instance.app.instance_type == "t3.micro" && !aws_instance.app.monitoring &&
      aws_instance.app.credit_specification[0].cpu_credits == "standard" &&
      aws_instance.app.root_block_device[0].encrypted && aws_ebs_volume.data.encrypted &&
      aws_instance.app.root_block_device[0].volume_type == "gp3" && aws_ebs_volume.data.type == "gp3"
    )
    error_message = "Require t3.micro, basic monitoring, IMDSv2, standard CPU credits, encrypted gp3, and no implicit public address or SSH key."
  }

  assert {
    condition = (
      startswith(aws_instance.app.user_data, "#cloud-config\n") &&
      local.pilot_cloud_config.swap.filename == "/swapfile" &&
      local.pilot_cloud_config.swap.size == 2147483648 &&
      local.pilot_cloud_config.swap.maxsize == 2147483648 &&
      local.pilot_cloud_config.write_files[0].content == "vm.swappiness = 10\n"
    )
    error_message = "Require 2 GiB of swap and swappiness 10 on the pilot host."
  }

  assert {
    condition = (
      aws_s3_bucket_versioning.backup.versioning_configuration[0].status == "Enabled" &&
      aws_s3_bucket_ownership_controls.backup.rule[0].object_ownership == "BucketOwnerEnforced" &&
      one(aws_s3_bucket_server_side_encryption_configuration.backup.rule).apply_server_side_encryption_by_default[0].sse_algorithm == "AES256" &&
      aws_s3_bucket_public_access_block.backup.block_public_acls &&
      aws_s3_bucket_public_access_block.backup.ignore_public_acls &&
      aws_s3_bucket_public_access_block.backup.block_public_policy &&
      aws_s3_bucket_public_access_block.backup.restrict_public_buckets &&
      !aws_s3_bucket.backup.force_destroy
    )
    error_message = "Require an encrypted, versioned, bucket-owned private bucket with explicit cleanup."
  }

  assert {
    condition = (
      length(aws_vpc_security_group_ingress_rule.https) == 1 &&
      alltrue([for rule in aws_vpc_security_group_ingress_rule.https : rule.from_port == 443 && rule.to_port == 443 && rule.ip_protocol == "tcp" && rule.cidr_ipv4 == "192.0.2.50/32"]) &&
      aws_vpc_security_group_egress_rule.https.from_port == 443 && aws_vpc_security_group_egress_rule.https.to_port == 443 &&
      aws_vpc_security_group_ingress_rule.acme_http.cidr_ipv4 == "0.0.0.0/0" &&
      aws_vpc_security_group_ingress_rule.acme_http.from_port == 80 && aws_vpc_security_group_ingress_rule.acme_http.to_port == 80
    )
    error_message = "Require allow-listed HTTPS, a separate public HTTP-01 validation port, and HTTPS-only egress."
  }

  assert {
    condition = toset(jsondecode(aws_iam_role_policy.session_manager.policy).Statement[0].Action) == toset([
      "ssm:UpdateInstanceInformation", "ssmmessages:CreateControlChannel", "ssmmessages:CreateDataChannel",
      "ssmmessages:OpenControlChannel", "ssmmessages:OpenDataChannel"
    ])
    error_message = "Limit the instance's Systems Manager policy to registration and session channels."
  }

  assert {
    condition = (
      jsondecode(aws_iam_role.verifier.assume_role_policy).Statement[0].Principal.AWS == var.verifier_operator_arn &&
      jsondecode(aws_iam_role.verifier.assume_role_policy).Statement[0].Condition.Bool["aws:MultiFactorAuthPresent"] == "true" &&
      toset(flatten([for statement in jsondecode(aws_iam_role_policy.verifier.policy).Statement : statement.Action])) == toset([
        "s3:GetBucketLocation", "s3:GetBucketVersioning", "s3:GetEncryptionConfiguration", "s3:GetBucketPublicAccessBlock",
        "s3:GetBucketOwnershipControls", "s3:ListBucketVersions", "s3:GetObjectVersion"
      ]) &&
      jsondecode(aws_iam_role_policy.verifier.policy).Statement[1].Condition.StringEquals["s3:prefix"] == "clouddr-demo/acceptance-1234567890abcdef/" &&
      jsondecode(aws_iam_role_policy.verifier.policy).Statement[2].Resource == "arn:aws:s3:::clouddr-offline-config-test/clouddr-demo/acceptance-1234567890abcdef/*"
    )
    error_message = "Require MFA and a named verifier with read-only access to exactly one acceptance namespace."
  }
}

run "reject_public_https" {
  command = plan

  variables {
    https_client_cidrs = ["0.0.0.0/0"]
  }

  expect_failures = [var.https_client_cidrs]
}

run "allow_explicit_public_review_https" {
  command = plan

  variables {
    public_review_https = true
  }

  assert {
    condition = (
      length(aws_vpc_security_group_ingress_rule.https) == 1 &&
      aws_vpc_security_group_ingress_rule.https["0.0.0.0/0"].cidr_ipv4 == "0.0.0.0/0" &&
      aws_vpc_security_group_ingress_rule.https["0.0.0.0/0"].from_port == 443 &&
      aws_vpc_security_group_ingress_rule.https["0.0.0.0/0"].to_port == 443 &&
      aws_vpc_security_group_ingress_rule.https["0.0.0.0/0"].ip_protocol == "tcp" &&
      aws_vpc_security_group_ingress_rule.acme_http.from_port == 80 &&
      aws_vpc_security_group_ingress_rule.acme_http.to_port == 80
    )
    error_message = "The explicit review mode must open only HTTPS in addition to the existing ACME listener."
  }
}

run "reject_cross_account_verifier" {
  command = plan

  variables {
    verifier_operator_arn = "arn:aws:iam::111111111111:user/mock-verifier"
  }

  expect_failures = [aws_iam_role.verifier]
}

run "reject_invalid_acceptance_run_id" {
  command = plan

  variables {
    acceptance_run_id = "../not-a-run-id"
  }

  expect_failures = [var.acceptance_run_id]
}

run "verifier_is_locked_without_operator" {
  command = plan

  variables {
    verifier_operator_arn = null
  }

  assert {
    condition     = alltrue([for statement in jsondecode(aws_iam_role.verifier.assume_role_policy).Statement : statement.Effect == "Deny"])
    error_message = "The verifier must have no entry point until a named MFA operator is assigned."
  }
}
