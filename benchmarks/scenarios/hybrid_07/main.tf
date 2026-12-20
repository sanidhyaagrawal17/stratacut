resource "aws_iam_role" "eks_deployer_role" {
  name = "eks_deployer_role"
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
          "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E:sub": "system:serviceaccount:cd:deployer-sa"
        }
      }
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "deployer_pol" {
  name = "deployer_pol"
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
      "Sid": "ReadChart",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::acme-helm/*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "deployer_a" {
  role       = aws_iam_role.eks_deployer_role.name
  policy_arn = aws_iam_policy.deployer_pol.arn
}
