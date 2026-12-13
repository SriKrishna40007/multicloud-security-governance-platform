output "service_account_email" {
  value = google_service_account.workload.email
}

output "custom_role_id" {
  value = google_project_iam_custom_role.bucket_reader.id
}
