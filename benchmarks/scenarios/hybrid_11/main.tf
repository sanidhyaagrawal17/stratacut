resource "aws_iam_role" "safe_worker_role" {
  name = "safe_worker_role"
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
          "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E:sub": "system:serviceaccount:shop-safe:safe-worker-irsa"
        }
      }
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "safe_worker_pol" {
  name = "safe_worker_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ScopedRead",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::acme-safe-data/*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "safe_worker_a" {
  role       = aws_iam_role.safe_worker_role.name
  policy_arn = aws_iam_policy.safe_worker_pol.arn
}
