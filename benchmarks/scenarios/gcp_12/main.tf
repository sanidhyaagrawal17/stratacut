resource "google_service_account" "reader_sa" {
  account_id = "reader-sa"
  project    = "safe-proj"
}

resource "google_project_iam_member" "reader_obj" {
  project = "safe-proj"
  role    = "roles/storage.objectViewer"
  member  = "serviceAccount:reader-sa@safe-proj.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "reader_logs" {
  project = "safe-proj"
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:reader-sa@safe-proj.iam.gserviceaccount.com"
}
