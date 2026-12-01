# Scheduled key audit: EventBridge Scheduler -> Lambda (Go, keyrot's policy engine)
# -> CloudWatch metric keyrot/KeysDueForRotation -> alarm (> 0) -> SNS.

# ---------------------------------------------------------------------------------------------
# Lambda

data "aws_iam_policy_document" "lambda_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["lambda.amazonaws.com"]
    }
  }
}

resource "aws_iam_role" "audit_lambda" {
  name_prefix        = "${var.name_prefix}-audit-"
  assume_role_policy = data.aws_iam_policy_document.lambda_assume.json
}

data "aws_iam_policy_document" "audit_lambda" {
  statement {
    sid       = "ReadTransferUsers"
    actions   = ["transfer:ListUsers", "transfer:DescribeUser"]
    resources = [aws_transfer_server.sftp.arn, "arn:${local.partition}:transfer:${var.region}:${local.account_id}:user/${aws_transfer_server.sftp.id}/*"]
  }
  statement {
    sid       = "PublishKeyrotMetrics"
    actions   = ["cloudwatch:PutMetricData"]
    resources = ["*"] # PutMetricData does not support resource-level permissions
    condition {
      test     = "StringEquals"
      variable = "cloudwatch:namespace"
      values   = ["keyrot"]
    }
  }
  statement {
    sid       = "Logs"
    actions   = ["logs:CreateLogStream", "logs:PutLogEvents"]
    resources = ["${aws_cloudwatch_log_group.audit_lambda.arn}:*"]
  }
}

resource "aws_iam_role_policy" "audit_lambda" {
  role   = aws_iam_role.audit_lambda.id
  policy = data.aws_iam_policy_document.audit_lambda.json
}

resource "aws_cloudwatch_log_group" "audit_lambda" {
  name              = "/aws/lambda/${var.name_prefix}-key-audit"
  retention_in_days = 14
}

resource "aws_lambda_function" "audit" {
  function_name    = "${var.name_prefix}-key-audit"
  role             = aws_iam_role.audit_lambda.arn
  runtime          = "provided.al2023"
  architectures    = ["arm64"]
  handler          = "bootstrap"
  filename         = var.lambda_zip
  source_code_hash = filebase64sha256(var.lambda_zip)
  timeout          = 60
  memory_size      = 128

  environment {
    variables = {
      SERVER_ID                 = aws_transfer_server.sftp.id
      METRIC_NAMESPACE          = "keyrot"
      MAX_KEY_AGE_DAYS          = tostring(var.max_key_age_days)
      ROTATION_DUE_WARNING_DAYS = tostring(var.rotation_due_warning_days)
    }
  }

  logging_config {
    log_format = "JSON"
    log_group  = aws_cloudwatch_log_group.audit_lambda.name
  }

  depends_on = [aws_iam_role_policy.audit_lambda]
}

# ---------------------------------------------------------------------------------------------
# EventBridge Scheduler

data "aws_iam_policy_document" "scheduler_assume" {
  statement {
    actions = ["sts:AssumeRole"]
    principals {
      type        = "Service"
      identifiers = ["scheduler.amazonaws.com"]
    }
    condition {
      test     = "StringEquals"
      variable = "aws:SourceAccount"
      values   = [local.account_id]
    }
  }
}

resource "aws_iam_role" "scheduler" {
  name_prefix        = "${var.name_prefix}-sched-"
  assume_role_policy = data.aws_iam_policy_document.scheduler_assume.json
}

resource "aws_iam_role_policy" "scheduler" {
  role = aws_iam_role.scheduler.id
  policy = jsonencode({
    Version   = "2012-10-17"
    Statement = [{ Effect = "Allow", Action = "lambda:InvokeFunction", Resource = aws_lambda_function.audit.arn }]
  })
}

resource "aws_scheduler_schedule" "audit" {
  name                = "${var.name_prefix}-daily-key-audit"
  schedule_expression = var.audit_schedule

  flexible_time_window {
    mode = "OFF"
  }

  target {
    arn      = aws_lambda_function.audit.arn
    role_arn = aws_iam_role.scheduler.arn
    retry_policy {
      maximum_retry_attempts = 2
    }
  }
}

# ---------------------------------------------------------------------------------------------
# Alarm

resource "aws_sns_topic" "alerts" {
  name = "${var.name_prefix}-key-alerts"
}

resource "aws_sns_topic_subscription" "email" {
  count     = var.alert_email == "" ? 0 : 1
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_metric_alarm" "keys_due" {
  alarm_name          = "${var.name_prefix}-keys-due-for-rotation"
  alarm_description   = "SSH keys on Transfer Family server ${aws_transfer_server.sftp.id} are due (or overdue) for rotation. Run: keyrot rotate --host <endpoint>"
  namespace           = "keyrot"
  metric_name         = "KeysDueForRotation"
  dimensions          = { ServerId = aws_transfer_server.sftp.id }
  statistic           = "Maximum"
  period              = 86400
  evaluation_periods  = 1
  comparison_operator = "GreaterThanThreshold"
  threshold           = 0
  # No data means the audit did not run: that is itself something to alert on.
  treat_missing_data = "breaching"
  alarm_actions      = [aws_sns_topic.alerts.arn]
  ok_actions         = [aws_sns_topic.alerts.arn]
}
