variable "project_id" {
  type = string
}

variable "bucket_name" {
  type = string
  validation {
    condition     = can(regex("^[a-z0-9][a-z0-9_.-]{1,61}[a-z0-9]$", var.bucket_name))
    error_message = "bucket_name must be a valid GCS bucket name."
  }
}

variable "location" {
  type    = string
  default = "AUSTRALIA-SOUTHEAST1"
}

variable "kms_key_name" {
  type    = string
  default = null
}

variable "reader_role" {
  type = string
  validation {
    condition     = !contains(["roles/owner", "roles/editor", "roles/viewer", "roles/storage.admin"], var.reader_role)
    error_message = "Basic and admin roles are not allowed; use a custom or narrowly scoped role."
  }
}

variable "reader_service_account" {
  type = string
}
