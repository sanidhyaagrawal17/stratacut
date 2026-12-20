resource "google_service_account" "ci_gke" {
  account_id = "ci-gke"
  project    = "acme-dev"
}

resource "google_project_iam_member" "ci_actas" {
  project = "acme-dev"
  role    = "roles/iam.serviceAccountUser"
  member  = "serviceAccount:ci-gke@acme-dev.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "ci_editor" {
  project = "acme-dev"
  role    = "roles/editor"
  member  = "serviceAccount:ci-gke@acme-dev.iam.gserviceaccount.com"
}
