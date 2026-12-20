resource "google_compute_network" "prod-vpc" {
  name                    = "prod-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_firewall" "allow-pg-public" {
  name      = "allow-pg-public"
  network   = google_compute_network.prod-vpc.name
  direction = "INGRESS"
  priority  = 1000
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["postgres-db"]
  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }
}

resource "google_compute_firewall" "allow-app-to-pg" {
  name      = "allow-app-to-pg"
  network   = google_compute_network.prod-vpc.name
  direction = "INGRESS"
  priority  = 1000
  source_tags   = ["app-tier"]
  target_tags   = ["postgres-db"]
  allow {
    protocol = "tcp"
    ports    = ["5432"]
  }
}
