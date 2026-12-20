resource "google_service_account" "billing_sa" {
  account_id = "billing-sa"
  project    = "acme-billing"
}

resource "google_project_iam_member" "pub_act" {
  project = "acme-billing"
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "allAuthenticatedUsers"
}

resource "google_project_iam_member" "billing_editor" {
  project = "acme-billing"
  role    = "roles/editor"
  member  = "serviceAccount:billing-sa@acme-billing.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "billing_logs" {
  project = "acme-billing"
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:billing-sa@acme-billing.iam.gserviceaccount.com"
}
