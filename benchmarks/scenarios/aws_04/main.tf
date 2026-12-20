resource "aws_iam_role" "support_auto_role" {
  name = "support_auto_role"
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

resource "aws_iam_policy" "support_auto_pol" {
  name = "support_auto_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AttachAny",
      "Effect": "Allow",
      "Action": [
        "iam:AttachRolePolicy"
      ],
      "Resource": [
        "*"
      ]
    },
    {
      "Sid": "ReadTickets",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::acme-tickets/*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "support_auto_a" {
  role       = aws_iam_role.support_auto_role.name
  policy_arn = aws_iam_policy.support_auto_pol.arn
}
