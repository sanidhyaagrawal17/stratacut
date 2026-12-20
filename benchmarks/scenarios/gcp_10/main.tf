resource "google_compute_network" "mesh-vpc" {
  name                    = "mesh-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_firewall" "allow-inet-web" {
  name      = "allow-inet-web"
  network   = google_compute_network.mesh-vpc.name
  direction = "INGRESS"
  priority  = 1000
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["web-tier"]
  allow {
    protocol = "tcp"
    ports    = ["443"]
  }
}

resource "google_compute_firewall" "allow-web-db-all" {
  name      = "allow-web-db-all"
  network   = google_compute_network.mesh-vpc.name
  direction = "INGRESS"
  priority  = 1000
  source_tags   = ["web-tier"]
  target_tags   = ["db-tier"]
  allow {
    protocol = "tcp"
    ports    = ["1-65535"]
  }
}

resource "google_compute_firewall" "allow-web-app-8080" {
  name      = "allow-web-app-8080"
  network   = google_compute_network.mesh-vpc.name
  direction = "INGRESS"
  priority  = 1000
  source_tags   = ["web-tier"]
  target_tags   = ["app-tier"]
  allow {
    protocol = "tcp"
    ports    = ["8080"]
  }
}
