resource "aws_iam_role" "billing_eks_role" {
  name = "billing_eks_role"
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
          "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E:sub": "system:serviceaccount:billing:billing-irsa"
        }
      }
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "billing_pol" {
  name = "billing_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Attach",
      "Effect": "Allow",
      "Action": [
        "iam:AttachRolePolicy"
      ],
      "Resource": [
        "*"
      ]
    },
    {
      "Sid": "PutInv",
      "Effect": "Allow",
      "Action": [
        "s3:PutObject"
      ],
      "Resource": [
        "arn:aws:s3:::acme-invoices/*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "billing_a" {
  role       = aws_iam_role.billing_eks_role.name
  policy_arn = aws_iam_policy.billing_pol.arn
}
