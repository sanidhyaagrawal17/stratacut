resource "google_service_account" "sync_sa" {
  account_id = "sync-sa"
  project    = "acme-prod"
}

resource "google_service_account" "admin_sa" {
  account_id = "admin-sa"
  project    = "acme-prod"
}

resource "google_project_iam_member" "sync_impersonate" {
  project = "acme-prod"
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "serviceAccount:sync-sa@acme-prod.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "admin_owner" {
  project = "acme-prod"
  role    = "roles/owner"
  member  = "serviceAccount:admin-sa@acme-prod.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "sync_obj" {
  project = "acme-prod"
  role    = "roles/storage.objectViewer"
  member  = "serviceAccount:sync-sa@acme-prod.iam.gserviceaccount.com"
}
