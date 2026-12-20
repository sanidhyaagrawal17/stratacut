resource "google_service_account" "dual_sa" {
  account_id = "dual-sa"
  project    = "acme-cloud"
}

resource "google_project_iam_member" "dual_tok" {
  project = "acme-cloud"
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "serviceAccount:dual-sa@acme-cloud.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "dual_own" {
  project = "acme-cloud"
  role    = "roles/editor"
  member  = "serviceAccount:dual-sa@acme-cloud.iam.gserviceaccount.com"
}
