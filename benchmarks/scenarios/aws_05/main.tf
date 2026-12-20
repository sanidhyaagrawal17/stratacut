resource "aws_iam_role" "pipeline_role" {
  name = "pipeline_role"
  assume_role_policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustPolicy",
      "Effect": "Allow",
      "Principal": "*",
      "Action": "sts:AssumeRole"
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "pipeline_pol" {
  name = "pipeline_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "CreateVer",
      "Effect": "Allow",
      "Action": [
        "iam:CreatePolicyVersion"
      ],
      "Resource": [
        "*"
      ]
    },
    {
      "Sid": "PushMetrics",
      "Effect": "Allow",
      "Action": [
        "cloudwatch:PutMetricData"
      ],
      "Resource": [
        "arn:aws:cloudwatch:us-east-1:111122223333:metric/ci"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "pipeline_a" {
  role       = aws_iam_role.pipeline_role.name
  policy_arn = aws_iam_policy.pipeline_pol.arn
}
