resource "aws_iam_role" "app_reader_role" {
  name = "app_reader_role"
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

resource "aws_iam_policy" "app_wildcard_admin" {
  name = "app_wildcard_admin"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "WildcardAll",
      "Effect": "Allow",
      "Action": [
        "*"
      ],
      "Resource": [
        "*"
      ]
    },
    {
      "Sid": "AppAssetsRead",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::acme-app-assets/*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "app_reader_attach" {
  role       = aws_iam_role.app_reader_role.name
  policy_arn = aws_iam_policy.app_wildcard_admin.arn
}
