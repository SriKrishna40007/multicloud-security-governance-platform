terraform {
  required_version = ">= 1.6.0"
  required_providers {
    google = {
      source  = "hashicorp/google"
      version = "~> 6.0"
    }
  }
}

# Nothing here is applied by the project. Run `tofu plan` only against a project you have approved.
provider "google" {
  project = var.project_id
  region  = var.region
}

variable "project_id" {
  type = string
}

variable "region" {
  type    = string
  default = "australia-southeast1"
}

module "network" {
  source     = "../../modules/network"
  project_id = var.project_id
  name       = "lab-dev"
  region     = var.region
}

module "iam" {
  source     = "../../modules/iam"
  project_id = var.project_id
  name       = "lab-dev"
}

module "storage" {
  source                 = "../../modules/storage"
  project_id             = var.project_id
  bucket_name            = "${var.project_id}-lab-dev-data"
  reader_role            = module.iam.custom_role_id
  reader_service_account = module.iam.service_account_email
}

output "bucket_name" {
  value = module.storage.bucket_name
}
