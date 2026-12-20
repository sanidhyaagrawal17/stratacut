resource "aws_iam_role" "dev_edge_role" {
  name = "dev_edge_role"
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

resource "aws_iam_role" "staging_pivot_role" {
  name = "staging_pivot_role"
  assume_role_policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustPolicy",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "arn:aws:iam::111122223333:role/dev_edge_role"
        ]
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
  POLICY
}

resource "aws_iam_role" "prod_secrets_role" {
  name = "prod_secrets_role"
  assume_role_policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustPolicy",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "arn:aws:iam::111122223333:role/staging_pivot_role"
        ]
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "dev_edge_pol" {
  name = "dev_edge_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeStaging",
      "Effect": "Allow",
      "Action": [
        "sts:AssumeRole"
      ],
      "Resource": [
        "arn:aws:iam::111122223333:role/staging_pivot_role"
      ]
    },
    {
      "Sid": "LogWrite",
      "Effect": "Allow",
      "Action": [
        "logs:PutLogEvents"
      ],
      "Resource": [
        "arn:aws:logs:us-east-1:111122223333:log-group:/dev/*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "staging_pivot_pol" {
  name = "staging_pivot_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeProd",
      "Effect": "Allow",
      "Action": [
        "sts:AssumeRole"
      ],
      "Resource": [
        "arn:aws:iam::111122223333:role/prod_secrets_role"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "prod_secrets_pol" {
  name = "prod_secrets_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadSecrets",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:GetSecretValue"
      ],
      "Resource": [
        "arn:aws:secretsmanager:us-east-1:111122223333:secret:prod-db-*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "dev_edge_a" {
  role       = aws_iam_role.dev_edge_role.name
  policy_arn = aws_iam_policy.dev_edge_pol.arn
}

resource "aws_iam_role_policy_attachment" "staging_a" {
  role       = aws_iam_role.staging_pivot_role.name
  policy_arn = aws_iam_policy.staging_pivot_pol.arn
}

resource "aws_iam_role_policy_attachment" "prod_secrets_a" {
  role       = aws_iam_role.prod_secrets_role.name
  policy_arn = aws_iam_policy.prod_secrets_pol.arn
}
