# AWS Transfer Family SFTP endpoint for keyrot (Slice 6).
#
#   COST: a Transfer Family server bills per hour while it exists, whether or not it is used.
#         Always run `make aws-down` (terraform destroy) when finished.
#
# SSH public keys for the user are deliberately NOT managed here: keyrot owns them (imports and
# deletes them via the Transfer API during rotation). If Terraform managed them too, the next
# `apply` would resurrect revoked keys. Seed the first key with `make aws-seed-key`.

data "aws_caller_identity" "current" {}
data "aws_partition" "current" {}

locals {
  account_id = data.aws_caller_identity.current.account_id
  partition  = data.aws_partition.current.partition
}

# ---------------------------------------------------------------------------------------------
# S3 storage behind the SFTP endpoint

resource "aws_s3_bucket" "sftp" {
  bucket_prefix = "${var.name_prefix}-sftp-"
  force_destroy = true # lab: lets `make aws-down` remove verification files too
}

resource "aws_s3_bucket_public_access_block" "sftp" {
  bucket                  = aws_s3_bucket.sftp.id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_server_side_encryption_configuration" "sftp" {
  bucket = aws_s3_bucket.sftp.id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

resource "aws_s3_bucket_ownership_controls" "sftp" {
  bucket = aws_s3_bucket.sftp.id
  rule {
    object_ownership = "BucketOwnerEnforced"
  }
}

# ---------------------------------------------------------------------------------------------
# IAM: the role the SFTP user assumes, scoped to its own home prefix

data "aws_iam_policy_document" "transfer_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["transfer.amazonaws.com"]
    }
    # Confused-deputy protection: only our account's Transfer servers may assume this role.
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
    condition {
      test     = "ArnLike"
      variable = "aws:SourceArn"
      values   = ["arn:${local.partition}:transfer:${var.region}:${local.account_id}:user/*"]
    }
  }
}

resource "aws_iam_role" "sftp_user" {
  name_prefix        = "${var.name_prefix}-sftp-user-"
  assume_role_policy = data.aws_iam_policy_document.transfer_assume.json
}

data "aws_iam_policy_document" "sftp_user" {
  statement {
    sid       = "ListOwnHome"
    actions   = ["s3:ListBucket"]
    resources = [aws_s3_bucket.sftp.arn]
    condition {
      test     = "StringLike"
      variable = "s3:prefix"
      values   = ["${var.user_name}/*", var.user_name]
    }
  }
  statement {
    sid = "ReadWriteOwnHome"
    actions = [
      "s3:PutObject", "s3:GetObject", "s3:DeleteObject", "s3:GetObjectVersion",
    ]
    resources = ["${aws_s3_bucket.sftp.arn}/${var.user_name}/*"]
  }
}

resource "aws_iam_role_policy" "sftp_user" {
  role   = aws_iam_role.sftp_user.id
  policy = data.aws_iam_policy_document.sftp_user.json
}

# Logging role so the server writes auth/transfer logs to CloudWatch (the AWS equivalent of
# the lab's sshd LogLevel VERBOSE - this is where you look first in an auth-failure RCA).
data "aws_iam_policy_document" "transfer_logging_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["transfer.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "transfer_logging" {
  name_prefix        = "${var.name_prefix}-transfer-log-"
  assume_role_policy = data.aws_iam_policy_document.transfer_logging_assume.json
}

resource "aws_iam_role_policy_attachment" "transfer_logging" {
  role       = aws_iam_role.transfer_logging.name
  policy_arn = "arn:${local.partition}:iam::aws:policy/service-role/AWSTransferLoggingAccess"
}

# ---------------------------------------------------------------------------------------------
# Transfer Family server + user

resource "aws_transfer_server" "sftp" {
  identity_provider_type = "SERVICE_MANAGED"
  protocols              = ["SFTP"]
  endpoint_type          = "PUBLIC"
  domain                 = "S3"
  security_policy_name   = "TransferSecurityPolicy-2025-03"
  logging_role           = aws_iam_role.transfer_logging.arn

  tags = {
    Name = "${var.name_prefix}-sftp"
  }
}

resource "aws_transfer_user" "svc" {
  server_id           = aws_transfer_server.sftp.id
  user_name           = var.user_name
  role                = aws_iam_role.sftp_user.arn
  home_directory_type = "LOGICAL"

  home_directory_mappings {
    entry  = "/"
    target = "/${aws_s3_bucket.sftp.id}/${var.user_name}"
  }
}
