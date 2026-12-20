resource "aws_iam_role" "worker_safe_role" {
  name = "worker_safe_role"
  assume_role_policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "TrustPolicy",
      "Effect": "Allow",
      "Principal": {
        "AWS": [
          "arn:aws:iam::111122223333:root"
        ]
      },
      "Action": "sts:AssumeRole"
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "worker_guarded_pol" {
  name = "worker_guarded_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadDocs",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::acme-docs/*"
      ]
    },
    {
      "Sid": "DenyIamEscalation",
      "Effect": "Deny",
      "Action": [
        "iam:*",
        "sts:AssumeRole"
      ],
      "Resource": [
        "*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "worker_safe_a" {
  role       = aws_iam_role.worker_safe_role.name
  policy_arn = aws_iam_policy.worker_guarded_pol.arn
}
