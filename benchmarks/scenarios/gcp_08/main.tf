resource "google_compute_network" "ops-vpc" {
  name                    = "ops-vpc"
  auto_create_subnetworks = false
}

resource "google_compute_firewall" "allow-ssh-inet" {
  name      = "allow-ssh-inet"
  network   = google_compute_network.ops-vpc.name
  direction = "INGRESS"
  priority  = 1000
  source_ranges = ["0.0.0.0/0"]
  target_tags   = ["worker-node"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}

resource "google_compute_firewall" "allow-bastion-ssh" {
  name      = "allow-bastion-ssh"
  network   = google_compute_network.ops-vpc.name
  direction = "INGRESS"
  priority  = 1000
  source_tags   = ["bastion"]
  target_tags   = ["worker-node"]
  allow {
    protocol = "tcp"
    ports    = ["22"]
  }
}
