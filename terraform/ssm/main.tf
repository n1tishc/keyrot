# keyrot SSM lab: lets the docker container "internal-gw" register as a Systems Manager hybrid
# (non-EC2) managed node, so keyrot can rotate its SSH keys through Run Command.
#
# Cost: registering hybrid nodes is free; Run Command on hybrid nodes is pay-as-you-go
# (about $0.002 per node per command, so one rotation is a cent or two). Nothing here bills by
# the hour. `make ssm-down` deregisters the node and destroys these resources.

terraform {
  required_version = ">= 1.9"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.74"
    }
  }
}

provider "aws" {
  region = var.region
  default_tags {
    tags = {
      Project   = "keyrot"
      ManagedBy = "terraform"
      Component = "ssm-lab"
    }
  }
}

variable "region" {
  description = "Region for the activation and the managed node"
  type        = string
  default     = "us-east-2"
}

variable "name" {
  description = "Name prefix"
  type        = string
  default     = "keyrot"
}

data "aws_caller_identity" "current" {}

# Role the SSM agent on the hybrid node assumes. Confused-deputy protection: only SSM acting for
# THIS account and region may assume it.
resource "aws_iam_role" "hybrid" {
  name = "${var.name}-ssm-hybrid"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ssm.amazonaws.com" }
      Action    = "sts:AssumeRole"
      Condition = {
        StringEquals = { "aws:SourceAccount" = data.aws_caller_identity.current.account_id }
        ArnLike      = { "aws:SourceArn" = "arn:aws:ssm:${var.region}:${data.aws_caller_identity.current.account_id}:*" }
      }
    }]
  })
}

resource "aws_iam_role_policy_attachment" "core" {
  role       = aws_iam_role.hybrid.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

# Single-use activation: one node, valid for 24 hours. The code is a credential (whoever has it
# can register a machine into this account), so it is a sensitive output written only to the
# gitignored lab/.keys/ssm.env.
resource "aws_ssm_activation" "lab" {
  name               = "${var.name}-internal-gw"
  description        = "keyrot lab internal-gw (docker)"
  iam_role           = aws_iam_role.hybrid.name
  registration_limit = 1
  expiration_date    = timeadd(plantimestamp(), "24h")
  depends_on         = [aws_iam_role_policy_attachment.core]

  lifecycle {
    ignore_changes = [expiration_date]
  }
}

# What the OPERATOR running keyrot needs - nothing more: run AWS-RunShellScript on managed
# nodes tagged for keyrot in this account/region, and read the results. Attach it to the role or
# user that runs `keyrot rotate` (not created here, to avoid touching your identities).
data "aws_iam_policy_document" "operator" {
  statement {
    sid       = "RunShellScriptDocument"
    actions   = ["ssm:SendCommand"]
    resources = ["arn:aws:ssm:${var.region}::document/AWS-RunShellScript"]
  }
  statement {
    sid       = "OnKeyrotNodesOnly"
    actions   = ["ssm:SendCommand"]
    resources = ["arn:aws:ssm:${var.region}:${data.aws_caller_identity.current.account_id}:managed-instance/*"]
    condition {
      test     = "StringEquals"
      variable = "ssm:resourceTag/Project"
      values   = ["keyrot"]
    }
  }
  statement {
    sid       = "ReadResults"
    actions   = ["ssm:GetCommandInvocation"]
    resources = ["*"]
  }
}

output "activation_id" {
  value = aws_ssm_activation.lab.id
}

output "activation_code" {
  value     = aws_ssm_activation.lab.activation_code
  sensitive = true
}

output "region" {
  value = var.region
}

output "operator_policy_json" {
  description = "Least-privilege IAM policy for whoever runs keyrot against ssm endpoints"
  value       = data.aws_iam_policy_document.operator.json
}
