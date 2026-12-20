resource "google_service_account" "frontend_sa" {
  account_id = "frontend-sa"
  project    = "prod-fin"
}

resource "google_project_iam_member" "fe_public_token" {
  project = "prod-fin"
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "allUsers"
}

resource "google_project_iam_member" "fe_owner" {
  project = "prod-fin"
  role    = "roles/owner"
  member  = "serviceAccount:frontend-sa@prod-fin.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "fe_storage" {
  project = "prod-fin"
  role    = "roles/storage.objectViewer"
  member  = "serviceAccount:frontend-sa@prod-fin.iam.gserviceaccount.com"
}
