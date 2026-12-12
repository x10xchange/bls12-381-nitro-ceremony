variable "ceremony" {
  description = "Use kzg for one PLONK parent or groth16 for the four-host Phase 2 layout."
  type        = string
  default     = "groth16"
  validation {
    condition     = contains(["kzg", "groth16"], var.ceremony)
    error_message = "Choose kzg or groth16."
  }
}

variable "region" {
  description = "AWS region for the ceremony hosts"
  type        = string
}

variable "account_id" {
  description = "AWS account ID (enforced via provider allowed_account_ids)"
  type        = string
}

variable "name_prefix" {
  description = "Resource name prefix"
  type        = string
  default     = "x10-bls-ceremony"
}

variable "instance_type" {
  description = "Nitro Enclave-capable EC2 instance type (r7i.8xlarge = 32 vCPU / 256 GiB RAM recommended for 2^24 Phase 2)"
  type        = string
  default     = "r7i.8xlarge"
}

variable "enclave_memory_mib" {
  description = "Memory in MiB reserved for the AWS Nitro Enclave (196608 = 192 GiB recommended for 2^24 BLS12-381 Phase 2)"
  type        = number
  default     = 196608
}

variable "enclave_cpu_count" {
  description = "Number of vCPUs reserved for the AWS Nitro Enclave (must be an even number < host vCPUs)"
  type        = number
  default     = 24
  validation {
    condition     = var.enclave_cpu_count >= 2 && var.enclave_cpu_count % 2 == 0
    error_message = "enclave_cpu_count must be an even integer >= 2."
  }
}

variable "root_volume_gb" {
  description = "Encrypted GP3 root EBS volume size in GiB for Phase 1/2 artifacts"
  type        = number
  default     = 500
}

variable "vpc_cidr" {
  description = "CIDR block for the isolated ceremony VPC"
  type        = string
  default     = "10.77.0.0/16"
}

variable "availability_zone" {
  description = "Optional first host placement when host_zones is empty"
  type        = string
  default     = ""
}

variable "existing_s3_bucket" {
  description = "Optional existing S3 bucket name for ceremony artifacts/attestations (if empty, Terraform creates a new bucket)"
  type        = string
  default     = ""
}

variable "host_zones" {
  description = "Optional AZ names in host order. KZG uses one zone. Groth16 uses four placements in at least three zones."
  type        = list(string)
  default     = []
  validation {
    condition     = length(var.host_zones) <= 1 || (length(var.host_zones) == 4 && length(distinct(var.host_zones)) >= 3)
    error_message = "Specify one KZG host zone or four Groth16 placements spanning at least three distinct AZs."
  }
}
