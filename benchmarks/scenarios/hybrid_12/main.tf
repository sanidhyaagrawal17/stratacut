resource "google_service_account" "safe_reader" {
  account_id = "safe-reader"
  project    = "safe-gcp"
}

resource "google_project_iam_member" "safe_obj_view" {
  project = "safe-gcp"
  role    = "roles/storage.objectViewer"
  member  = "serviceAccount:safe-reader@safe-gcp.iam.gserviceaccount.com"
}
