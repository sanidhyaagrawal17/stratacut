resource "google_service_account" "ci_runner_sa" {
  account_id = "ci-runner-sa"
  project    = "acme-ci"
}

resource "google_service_account" "release_sa" {
  account_id = "release-sa"
  project    = "acme-ci"
}

resource "google_project_iam_member" "public_trigger" {
  project = "acme-ci"
  role    = "roles/iam.serviceAccountUser"
  member  = "allUsers"
}

resource "google_project_iam_member" "ci_actas" {
  project = "acme-ci"
  role    = "roles/iam.serviceAccountUser"
  member  = "serviceAccount:ci-runner-sa@acme-ci.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "release_admin" {
  project = "acme-ci"
  role    = "roles/iam.securityAdmin"
  member  = "serviceAccount:release-sa@acme-ci.iam.gserviceaccount.com"
}
