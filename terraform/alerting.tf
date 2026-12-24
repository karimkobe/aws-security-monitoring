variable "alert_email" {
  description = "My email for security alerts, kept in gitignored tfvars"
  type        = string
}

resource "aws_sns_topic" "alerts" {
  name = "secure-monitoring-alerts"

  tags = { Name = "secure-monitoring-alerts" }
}

resource "aws_sns_topic_subscription" "email" {
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

# My Lambda role: publish to my one topic, write its own logs, nothing else
resource "aws_iam_role" "alert_lambda" {
  name = "secure-monitoring-alert-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
}

resource "aws_iam_policy" "alert_publish" {
  name = "secure-monitoring-alert-publish"

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect   = "Allow"
      Action   = ["sns:Publish"]
      Resource = [aws_sns_topic.alerts.arn]
    }]
  })
}

resource "aws_iam_role_policy_attachment" "alert_publish" {
  role       = aws_iam_role.alert_lambda.name
  policy_arn = aws_iam_policy.alert_publish.arn
}

resource "aws_iam_role_policy_attachment" "alert_logs" {
  role       = aws_iam_role.alert_lambda.name
  policy_arn = "arn:aws:iam::aws:policy/service-role/AWSLambdaBasicExecutionRole"
}

data "archive_file" "alert_lambda" {
  type        = "zip"
  source_file = "${path.module}/../lambda/alert.py"
  output_path = "${path.module}/alert_lambda.zip"
}

resource "aws_lambda_function" "alert" {
  function_name    = "secure-monitoring-alert"
  role             = aws_iam_role.alert_lambda.arn
  handler          = "alert.handler"
  runtime          = "python3.12"
  filename         = data.archive_file.alert_lambda.output_path
  source_code_hash = data.archive_file.alert_lambda.output_base64sha256
  timeout          = 30

  environment {
    variables = {
      SNS_TOPIC_ARN = aws_sns_topic.alerts.arn
    }
  }

  tags = { Name = "secure-monitoring-alert" }
}

# Rule 1: root account login — this should almost never happen
resource "aws_cloudwatch_event_rule" "root_login" {
  name        = "secure-monitoring-root-login"
  description = "I alert on every root account console login"

  event_pattern = jsonencode({
    source        = ["aws.signin"]
    "detail-type" = ["AWS Console Sign In via CloudTrail"]
    detail = {
      userIdentity = { type = ["Root"] }
    }
  })
}

# Rule 2: security group changes — opening doors in the network
resource "aws_cloudwatch_event_rule" "sg_changes" {
  name        = "secure-monitoring-sg-changes"
  description = "I alert on security group rule changes"

  event_pattern = jsonencode({
    source        = ["aws.ec2"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
    eventName = ["AuthorizeSecurityGroupIngress", "RevokeSecurityGroupIngress", "AuthorizeSecurityGroupEgress", "RevokeSecurityGroupEgress", "CreateSecurityGroup", "DeleteSecurityGroup"] }
  })
}

# Rule 3: IAM changes — identity is the new perimeter
resource "aws_cloudwatch_event_rule" "iam_changes" {
  name        = "secure-monitoring-iam-changes"
  description = "I alert on IAM user, key, and policy changes"

  event_pattern = jsonencode({
    source        = ["aws.iam"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
    eventName = ["CreateUser", "DeleteUser", "CreateAccessKey", "DeleteAccessKey", "AttachUserPolicy", "DetachUserPolicy", "PutUserPolicy", "DeleteUserPolicy", "CreatePolicy", "CreatePolicyVersion", "CreateLoginProfile", "UpdateLoginProfile", "DeleteLoginProfile"] }
  })
}

resource "aws_cloudwatch_event_target" "root_login" {
  rule = aws_cloudwatch_event_rule.root_login.name
  arn  = aws_lambda_function.alert.arn
}

resource "aws_cloudwatch_event_target" "sg_changes" {
  rule = aws_cloudwatch_event_rule.sg_changes.name
  arn  = aws_lambda_function.alert.arn
}

resource "aws_cloudwatch_event_target" "iam_changes" {
  rule = aws_cloudwatch_event_rule.iam_changes.name
  arn  = aws_lambda_function.alert.arn
}

resource "aws_lambda_permission" "root_login" {
  statement_id  = "AllowEventBridgeRootLogin"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.alert.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.root_login.arn
}

resource "aws_lambda_permission" "sg_changes" {
  statement_id  = "AllowEventBridgeSgChanges"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.alert.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.sg_changes.arn
}

resource "aws_lambda_permission" "iam_changes" {
  statement_id  = "AllowEventBridgeIamChanges"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.alert.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.iam_changes.arn
}

# Rule 4: CloudTrail tampering — turning off the cameras
resource "aws_cloudwatch_event_rule" "cloudtrail_tampering" {
  name        = "secure-monitoring-cloudtrail-tampering"
  description = "I alert if anyone stops, deletes, or changes my trail"

  event_pattern = jsonencode({
    source        = ["aws.cloudtrail"]
    "detail-type" = ["AWS API Call via CloudTrail"]
    detail = {
      eventName = ["StopLogging", "DeleteTrail", "UpdateTrail", "PutEventSelectors"]
    }
  })
}

resource "aws_cloudwatch_event_target" "cloudtrail_tampering" {
  rule = aws_cloudwatch_event_rule.cloudtrail_tampering.name
  arn  = aws_lambda_function.alert.arn
}

resource "aws_lambda_permission" "cloudtrail_tampering" {
  statement_id  = "AllowEventBridgeCloudTrailTampering"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.alert.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.cloudtrail_tampering.arn
}