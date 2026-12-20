resource "aws_iam_role" "ci_worker_role" {
  name = "ci_worker_role"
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

resource "aws_iam_role" "prod_admin_role" {
  name = "prod_admin_role"
  assume_role_policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustPolicy",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "arn:aws:iam::111122223333:role/ci_worker_role"
        ]
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "ci_passrole_pol" {
  name = "ci_passrole_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "OverbroadPass",
      "Effect": "Allow",
      "Action": [
        "iam:PassRole"
      ],
      "Resource": [
        "*"
      ]
    },
    {
      "Sid": "ReadArtifacts",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::acme-ci-artifacts/*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "prod_admin_pol" {
  name = "prod_admin_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Admin",
      "Effect": "Allow",
      "Action": [
        "*"
      ],
      "Resource": [
        "*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "ci_attach" {
  role       = aws_iam_role.ci_worker_role.name
  policy_arn = aws_iam_policy.ci_passrole_pol.arn
}

resource "aws_iam_role_policy_attachment" "prod_admin_attach" {
  role       = aws_iam_role.prod_admin_role.name
  policy_arn = aws_iam_policy.prod_admin_pol.arn
}
