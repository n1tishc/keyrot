variable "region" {
  description = "AWS region for the Transfer Family server."
  type        = string
  default     = "us-east-1"
}

variable "name_prefix" {
  description = "Prefix for resource names."
  type        = string
  default     = "keyrot"
}

variable "user_name" {
  description = "Transfer Family (service-managed) user that keyrot rotates keys for."
  type        = string
  default     = "svc_edt"
}

variable "max_key_age_days" {
  description = "Policy: maximum SSH key age."
  type        = number
  default     = 90
}

variable "rotation_due_warning_days" {
  description = "Policy: a key is 'due' this many days before reaching max age."
  type        = number
  default     = 14
}

variable "audit_schedule" {
  description = "EventBridge Scheduler expression for the key audit Lambda."
  type        = string
  default     = "rate(1 day)"
}

variable "alert_email" {
  description = "Optional email subscribed to the KeysDueForRotation alarm (empty = no subscription)."
  type        = string
  default     = ""
}

variable "lambda_zip" {
  description = "Path to the built audit Lambda (make aws-lambda-build)."
  type        = string
  default     = "build/keyrot-lambda.zip"
}
