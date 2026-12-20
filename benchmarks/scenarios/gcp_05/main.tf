resource "google_service_account" "media_sa" {
  account_id = "media-sa"
  project    = "acme-media"
}

resource "google_project_iam_binding" "public_storage_admin" {
  project = "acme-media"
  role    = "roles/storage.admin"
  members = ["allUsers", "serviceAccount:media-sa@acme-media.iam.gserviceaccount.com"]
}

resource "google_project_iam_member" "media_viewer" {
  project = "acme-media"
  role    = "roles/storage.objectViewer"
  member  = "serviceAccount:media-sa@acme-media.iam.gserviceaccount.com"
}
