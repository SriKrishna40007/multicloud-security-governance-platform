resource "google_service_account" "workload" {
  account_id   = "${var.name}-workload"
  display_name = "Workload service account (${var.name})"
  project      = var.project_id
}

# Custom role with only the permissions the workload needs (no basic roles such as owner/editor).
resource "google_project_iam_custom_role" "bucket_reader" {
  role_id     = replace("${var.name}_bucket_reader", "-", "_")
  title       = "Bucket object reader (${var.name})"
  description = "Read objects from buckets; no write or delete."
  project     = var.project_id
  permissions = ["storage.objects.get", "storage.objects.list"]
}

resource "google_project_iam_member" "workload_reader" {
  project = var.project_id
  role    = google_project_iam_custom_role.bucket_reader.id
  member  = "serviceAccount:${google_service_account.workload.email}"
}
