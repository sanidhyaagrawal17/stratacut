resource "aws_iam_role" "analytics_role" {
  name = "analytics_role"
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

resource "aws_iam_policy" "analytics_overbroad" {
  name = "analytics_overbroad"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AllSecrets",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:*"
      ],
      "Resource": [
        "*"
      ]
    },
    {
      "Sid": "AllS3",
      "Effect": "Allow",
      "Action": [
        "s3:*"
      ],
      "Resource": [
        "*"
      ]
    },
    {
      "Sid": "ReportsRead",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::acme-reports/*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "analytics_a" {
  role       = aws_iam_role.analytics_role.name
  policy_arn = aws_iam_policy.analytics_overbroad.arn
}
