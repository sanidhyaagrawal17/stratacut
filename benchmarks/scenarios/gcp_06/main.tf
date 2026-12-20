resource "google_service_account" "dev_app_sa" {
  account_id = "dev-app-sa"
  project    = "dev-proj"
}

resource "google_service_account" "prod_api_sa" {
  account_id = "prod-api-sa"
  project    = "prod-proj"
}

resource "google_project_iam_member" "dev_public" {
  project = "dev-proj"
  role    = "roles/iam.serviceAccountTokenCreator"
  member  = "allUsers"
}

resource "google_project_iam_member" "cross_proj_editor" {
  project = "prod-proj"
  role    = "roles/editor"
  member  = "serviceAccount:dev-app-sa@dev-proj.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "prod_read" {
  project = "prod-proj"
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:prod-api-sa@prod-proj.iam.gserviceaccount.com"
}
