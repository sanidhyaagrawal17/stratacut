resource "aws_iam_role" "eks_worker_role" {
  name = "eks_worker_role"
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
          "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E:sub": "system:serviceaccount:shop:worker-irsa"
        }
      }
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
          "arn:aws:iam::111122223333:role/eks_worker_role"
        ]
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "worker_pol" {
  name = "worker_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "PassAny",
      "Effect": "Allow",
      "Action": [
        "iam:PassRole"
      ],
      "Resource": [
        "*"
      ]
    },
    {
      "Sid": "ReadUploads",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::acme-uploads/*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "admin_pol" {
  name = "admin_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "All",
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

resource "aws_iam_role_policy_attachment" "worker_a" {
  role       = aws_iam_role.eks_worker_role.name
  policy_arn = aws_iam_policy.worker_pol.arn
}

resource "aws_iam_role_policy_attachment" "admin_a" {
  role       = aws_iam_role.prod_admin_role.name
  policy_arn = aws_iam_policy.admin_pol.arn
}
