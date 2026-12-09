variable "account_id" {
  description = "Explicitly approved AWS account ID."
  type        = string
  validation {
    condition     = can(regex("^[0-9]{12}$", var.account_id))
    error_message = "Supply a 12-digit account ID."
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "availability_zone" {
  description = "Approved single availability zone in the selected region."
  type        = string
}

variable "ubuntu_ami_id" {
  description = "Independently verified Canonical Ubuntu 24.04 LTS amd64 AMI ID in the selected region."
  type        = string
  validation {
    condition     = can(regex("^ami-[0-9a-f]{17}$", var.ubuntu_ami_id))
    error_message = "Supply a regional AMI ID."
  }
}

variable "bucket_name" {
  description = "New globally unique private bucket name, supplied after authorization."
  type        = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$", var.bucket_name))
    error_message = "Use a 3–63 character DNS-compatible name without dots."
  }
}

variable "workload_prefix" {
  description = "Exact object namespace assigned to this installation."
  type        = string
  default     = "clouddr-demo"
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9-]{2,39}$", var.workload_prefix))
    error_message = "Use a single lowercase alphanumeric or hyphen prefix."
  }
}

variable "https_client_cidrs" {
  description = "Approved IPv4 client network ranges. Each range must be /24 or narrower."
  type        = set(string)
  validation {
    condition = length(var.https_client_cidrs) > 0 && alltrue([
      for cidr in var.https_client_cidrs : try(can(cidrnetmask(cidr)) && tonumber(split("/", cidr)[1]) >= 24, false)
    ])
    error_message = "Supply one or more IPv4 CIDRs of /24 or narrower."
  }
}

variable "public_review_https" {
  description = "Explicitly authorize internet IPv4 access to authenticated HTTPS for an academic review. Set false to restore the narrow HTTPS allowlist."
  type        = bool
  default     = false
}

variable "bootstrap_key_name" {
  description = "Optional existing EC2 public key for artifact transfer using Session Manager SSH. No port 22 ingress."
  type        = string
  default     = null
}

variable "verifier_operator_arn" {
  description = "Approved IAM user for the independent verifier. Omit to leave the role locked until the named verifier is ready."
  type        = string
  default     = null
  validation {
    condition     = var.verifier_operator_arn == null || can(regex("^arn:aws:iam::[0-9]{12}:user/[A-Za-z0-9+=,.@_/-]+$", var.verifier_operator_arn))
    error_message = "Provide the exact authorized IAM user ARN, without wildcards."
  }
}

variable "acceptance_run_id" {
  description = "Approved disposable S3 acceptance run ID. Use a new ID and review the verifier policy before a rerun."
  type        = string
  validation {
    condition     = can(regex("^[a-f0-9]{16}$", var.acceptance_run_id))
    error_message = "Supply a run ID of 16 lowercase hexadecimal digits."
  }
}
