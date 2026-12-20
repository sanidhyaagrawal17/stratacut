resource "google_service_account" "frontend_sa" {
  account_id = "frontend-sa"
  project    = "acme-prod"
}

resource "google_service_account" "deploy_sa" {
  account_id = "deploy-sa"
  project    = "acme-prod"
}

resource "google_project_iam_member" "inet_fe" {
  project = "acme-prod"
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "allUsers"
}

resource "google_project_iam_member" "fe_to_deploy" {
  project = "acme-prod"
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "serviceAccount:frontend-sa@acme-prod.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "deploy_owner" {
  project = "acme-prod"
  role    = "roles/owner"
  member  = "serviceAccount:deploy-sa@acme-prod.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "fe_read" {
  project = "acme-prod"
  role    = "roles/storage.objectViewer"
  member  = "serviceAccount:frontend-sa@acme-prod.iam.gserviceaccount.com"
}
