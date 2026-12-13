# Separate OpenTofu implementation of the logging baseline. It is NOT CloudFormation:
# different engine, state model and language. See docs/OPENTOFU_VS_CLOUDFORMATION.md.
variable "environment" {
  type    = string
  default = "dev"
  validation {
    condition     = contains(["dev", "test", "prod"], var.environment)
    error_message = "environment must be dev, test or prod."
  }
}

variable "trusted_account_id" {
  type    = string
  default = ""
}

locals {
  retention_days = { dev = 30, test = 90, prod = 365 }[var.environment]
}

data "aws_caller_identity" "current" {}

resource "aws_kms_key" "logs" {
  description         = "Log encryption key (${var.environment})"
  enable_key_rotation = true
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "AccountAdministration"
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${data.aws_caller_identity.current.account_id}:root" }
      Action    = "kms:*"
      Resource  = "*"
    }]
  })
}

resource "aws_s3_bucket" "logs" {
  #checkov:skip=CKV_AWS_18:Central log sink; logging to itself is circular. Production would log to a separate bucket.
  #checkov:skip=CKV_AWS_144:Cross-region replication needs a second bucket and region; out of scope for the zero-budget lab.
  #checkov:skip=CKV2_AWS_62:Event notifications are not required for this bucket.
  bucket_prefix = "lab-central-logs-"
  tags          = { Environment = var.environment, Purpose = "central-logs" }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    bucket_key_enabled = true
    apply_server_side_encryption_by_default {
      sse_algorithm     = "aws:kms"
      kms_master_key_id = aws_kms_key.logs.arn
    }
  }
}

resource "aws_s3_bucket_versioning" "logs" {
  bucket = aws_s3_bucket.logs.id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_lifecycle_configuration" "logs" {
  bucket = aws_s3_bucket.logs.id
  rule {
    id     = "ExpireOldVersions"
    status = "Enabled"
    filter {}
    noncurrent_version_expiration {
      noncurrent_days = 365
    }
    abort_incomplete_multipart_upload {
      days_after_initiation = 7
    }
  }
}

resource "aws_s3_bucket_public_access_block" "logs" {
  bucket                  = aws_s3_bucket.logs.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_policy" "logs" {
  bucket = aws_s3_bucket.logs.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Sid       = "DenyInsecureTransport"
      Effect    = "Deny"
      Principal = "*"
      Action    = "s3:*"
      Resource  = [aws_s3_bucket.logs.arn, "${aws_s3_bucket.logs.arn}/*"]
      Condition = { Bool = { "aws:SecureTransport" = "false" } }
    }]
  })
}

resource "aws_cloudwatch_log_group" "audit" {
  #checkov:skip=CKV_AWS_338:Retention is environment-driven (30/90/365 days); only prod meets one year by design.
  retention_in_days = local.retention_days
  kms_key_id        = aws_kms_key.logs.arn
}

resource "aws_iam_role" "audit_reader" {
  count = var.trusted_account_id == "" ? 0 : 1
  name  = "lab-audit-reader"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { AWS = "arn:aws:iam::${var.trusted_account_id}:root" }
      Action    = "sts:AssumeRole"
      Condition = { Bool = { "aws:MultiFactorAuthPresent" = "true" } }
    }]
  })
}

resource "aws_iam_role_policy" "audit_reader" {
  count = var.trusted_account_id == "" ? 0 : 1
  name  = "ReadAuditLogsOnly"
  role  = aws_iam_role.audit_reader[0].id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      { Effect = "Allow", Action = ["s3:GetObject"], Resource = "${aws_s3_bucket.logs.arn}/*" },
      { Effect = "Allow", Action = ["s3:ListBucket"], Resource = aws_s3_bucket.logs.arn },
      { Effect = "Allow", Action = ["logs:FilterLogEvents", "logs:GetLogEvents"], Resource = aws_cloudwatch_log_group.audit.arn }
    ]
  })
}

output "bucket_name" {
  value = aws_s3_bucket.logs.id
}
