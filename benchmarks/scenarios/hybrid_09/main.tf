resource "aws_vpc" "bi_vpc" {
  cidr_block = "10.70.0.0/16"
}

resource "aws_security_group" "bi_rds_sg" {
  name   = "bi_rds_sg"
  vpc_id = aws_vpc.bi_vpc.id
  ingress {
    from_port = 5432
    to_port   = 5432
    protocol  = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

resource "aws_iam_role" "bi_report_role" {
  name = "bi_report_role"
  assume_role_policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "IrsaTrust",
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::111122223333:oidc-provider/oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E:sub": "system:serviceaccount:bi:report-sa"
        }
      }
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "bi_pol" {
  name = "bi_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "SecretsStar",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:*"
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
        "arn:aws:s3:::acme-bi/*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "bi_a" {
  role       = aws_iam_role.bi_report_role.name
  policy_arn = aws_iam_policy.bi_pol.arn
}
