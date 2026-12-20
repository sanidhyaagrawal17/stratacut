resource "google_compute_network" "cache-vpc" {
  name                    = "cache-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_firewall" "allow-redis-world" {
  name      = "allow-redis-world"
  network   = google_compute_network.cache-vpc.name
  direction = "INGRESS"
  priority  = 1000
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["redis-cache"]
  allow {
    protocol = "tcp"
    ports    = ["6379"]
  }
}

resource "google_compute_firewall" "allow-api-redis" {
  name      = "allow-api-redis"
  network   = google_compute_network.cache-vpc.name
  direction = "INGRESS"
  priority  = 1000
  source_tags   = ["api-svc"]
  target_tags   = ["redis-cache"]
  allow {
    protocol = "tcp"
    ports    = ["6379"]
  }
}
