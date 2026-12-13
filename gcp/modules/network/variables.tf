variable "project_id" {
  type = string
}

variable "name" {
  type = string
  validation {
    condition     = can(regex("^[a-z]([-a-z0-9]{0,20}[a-z0-9])?$", var.name))
    error_message = "name must be lowercase letters, digits and hyphens, up to 22 characters."
  }
}

variable "region" {
  type    = string
  default = "australia-southeast1"
}

variable "private_cidr" {
  type    = string
  default = "10.10.0.0/24"
  validation {
    condition     = can(cidrhost(var.private_cidr, 0))
    error_message = "private_cidr must be a valid CIDR block."
  }
}
