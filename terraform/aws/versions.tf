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
      # Transfer Family bills hourly per endpoint: destroy with `make aws-down` when done.
      CostNote = "destroy-after-demo"
    }
  }
}
