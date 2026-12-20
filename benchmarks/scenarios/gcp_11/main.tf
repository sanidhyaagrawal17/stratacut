resource "google_compute_network" "guarded-vpc" {
  name                    = "guarded-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_firewall" "deny-pg-public" {
  name      = "deny-pg-public"
  network   = google_compute_network.guarded-vpc.name
  direction = "INGRESS"
  priority  = 100
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["db-guarded"]
  deny {
    protocol = "tcp"
    ports    = ["5432"]
  }
}

resource "google_compute_firewall" "allow-pg-broad" {
  name      = "allow-pg-broad"
  network   = google_compute_network.guarded-vpc.name
  direction = "INGRESS"
  priority  = 1000
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["db-guarded"]
  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }
}

resource "google_compute_firewall" "allow-backend-pg" {
  name      = "allow-backend-pg"
  network   = google_compute_network.guarded-vpc.name
  direction = "INGRESS"
  priority  = 200
  source_tags   = ["backend-safe"]
  target_tags   = ["db-guarded"]
  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }
}
