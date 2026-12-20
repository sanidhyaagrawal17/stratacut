resource "aws_iam_role" "mesh_aws_role" {
  name = "mesh_aws_role"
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
          "oidc.eks.us-east-1.amazonaws.com/id/EXAMPLED539D4633E53DE1B716D3041E:sub": "system:serviceaccount:mesh:aws-sync-sa"
        }
      }
    }
  ]
}
  POLICY
}

resource "aws_iam_policy" "mesh_aws_pol" {
  name = "mesh_aws_pol"
  policy = <<-POLICY
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "Wildcard",
      "Effect": "Allow",
      "Action": [
        "*"
      ],
      "Resource": [
        "*"
      ]
    },
    {
      "Sid": "LegitRead",
      "Effect": "Allow",
      "Action": [
        "s3:GetObject"
      ],
      "Resource": [
        "arn:aws:s3:::mesh-config/*"
      ]
    }
  ]
}
  POLICY
}

resource "aws_iam_role_policy_attachment" "mesh_aws_a" {
  role       = aws_iam_role.mesh_aws_role.name
  policy_arn = aws_iam_policy.mesh_aws_pol.arn
}

resource "google_service_account" "mesh_gcp_sa" {
  account_id = "mesh-gcp"
  project    = "multi-prod"
}

resource "google_project_iam_member" "mesh_gcp_owner" {
  project = "multi-prod"
  role    = "roles/owner"
  member  = "serviceAccount:mesh-gcp@multi-prod.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "mesh_gcp_view" {
  project = "multi-prod"
  role    = "roles/storage.objectViewer"
  member  = "serviceAccount:mesh-gcp@multi-prod.iam.gserviceaccount.com"
}
