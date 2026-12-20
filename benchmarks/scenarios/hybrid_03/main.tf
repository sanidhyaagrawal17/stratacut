resource "aws_iam_role" "orders_eks_role" {
  name = "orders_eks_role"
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
          "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E:sub": "system:serviceaccount:orders:orders-sa"
        }
      }
    }
  ]
}
  POLICY
}

resource "aws_iam_role" "prod_db_role" {
  name = "prod_db_role"
  assume_role_policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustPolicy",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "arn:aws:iam::111122223333:role/orders_eks_role"
        ]
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "orders_pol" {
  name = "orders_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "AssumeDb",
      "Effect": "Allow",
      "Action": [
        "sts:AssumeRole"
      ],
      "Resource": [
        "arn:aws:iam::111122223333:role/prod_db_role"
      ]
    },
    {
      "Sid": "OrderEvents",
      "Effect": "Allow",
      "Action": [
        "sqs:SendMessage"
      ],
      "Resource": [
        "arn:aws:sqs:us-east-1:111122223333:orders"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "prod_db_pol" {
  name = "prod_db_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Secrets",
      "Effect": "Allow",
      "Action": [
        "secretsmanager:GetSecretValue"
      ],
      "Resource": [
        "arn:aws:secretsmanager:us-east-1:111122223333:secret:orders-db"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "orders_a" {
  role       = aws_iam_role.orders_eks_role.name
  policy_arn = aws_iam_policy.orders_pol.arn
}

resource "aws_iam_role_policy_attachment" "prod_db_a" {
  role       = aws_iam_role.prod_db_role.name
  policy_arn = aws_iam_policy.prod_db_pol.arn
}
