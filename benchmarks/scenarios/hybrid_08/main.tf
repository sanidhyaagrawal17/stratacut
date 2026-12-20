resource "google_service_account" "etl_stg" {
  account_id = "etl-stg"
  project    = "stg-core"
}

resource "google_project_iam_member" "cross_prod_owner" {
  project = "prod-core"
  role    = "roles/owner"
  member  = "serviceAccount:etl-stg@stg-core.iam.gserviceaccount.com"
}

resource "google_project_iam_member" "stg_logs" {
  project = "stg-core"
  role    = "roles/logging.logWriter"
  member  = "serviceAccount:etl-stg@stg-core.iam.gserviceaccount.com"
}
