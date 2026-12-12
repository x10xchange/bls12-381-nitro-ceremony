terraform {
  required_version = ">= 1.5"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 5.0"
    }
  }
}

provider "aws" {
  region              = var.region
  allowed_account_ids = [var.account_id]
}

data "aws_availability_zones" "available" {
  state = "available"
  filter {
    name   = "zone-type"
    values = ["availability-zone"]
  }
}

data "aws_ami" "ceremony" {
  owners = ["amazon"]
  filter {
    name   = "name"
    values = ["al2023-ami-2023.12.20261204.0-kernel-6.18-x86_64"]
  }
}

locals {
  # Retain the original first host's zone on upgrade. Place hosts B and C
  # in distinct other zones and D in the first zone by default.
  host_count     = var.ceremony == "kzg" ? 1 : 4
  first_zone     = var.availability_zone != "" ? var.availability_zone : data.aws_availability_zones.available.names[0]
  other_zones    = [for z in data.aws_availability_zones.available.names : z if z != local.first_zone]
  default_zones  = var.ceremony == "kzg" ? [local.first_zone] : concat([local.first_zone], slice(local.other_zones, 0, min(2, length(local.other_zones))), [local.first_zone])
  host_zones     = length(var.host_zones) > 0 ? var.host_zones : local.default_zones
  create_bucket  = var.existing_s3_bucket == ""
  artifacts_name = local.create_bucket ? aws_s3_bucket.artifacts[0].id : var.existing_s3_bucket
  artifacts_arn  = local.create_bucket ? aws_s3_bucket.artifacts[0].arn : "arn:aws:s3:::${var.existing_s3_bucket}"
  common_tags = {
    Project   = "x10-bls12381-ceremony"
    ManagedBy = "terraform"
  }
}

# --- Dedicated isolated VPC (zero inbound ports; SSM Session Manager only) ---

resource "aws_vpc" "ceremony" {
  cidr_block           = var.vpc_cidr
  enable_dns_hostnames = true
  enable_dns_support   = true
  tags                 = merge(local.common_tags, { Name = "${var.name_prefix}-vpc" })
}

resource "aws_internet_gateway" "ceremony" {
  vpc_id = aws_vpc.ceremony.id
  tags   = merge(local.common_tags, { Name = "${var.name_prefix}-igw" })
}

moved {
  from = aws_subnet.ceremony
  to   = aws_subnet.ceremony[0]
}
moved {
  from = aws_route_table_association.ceremony
  to   = aws_route_table_association.ceremony[0]
}
moved {
  from = aws_instance.ceremony_host
  to   = aws_instance.ceremony_host[0]
}

resource "aws_subnet" "ceremony" {
  count = local.host_count
  lifecycle {
    precondition {
      condition     = length(local.host_zones) == local.host_count && alltrue([for z in local.host_zones : contains(data.aws_availability_zones.available.names, z)])
      error_message = "Select one available AZ for KZG or four placements across at least three available AZs for Groth16."
    }
  }
  vpc_id                  = aws_vpc.ceremony.id
  cidr_block              = cidrsubnet(var.vpc_cidr, 4, count.index)
  availability_zone       = try(local.host_zones[count.index], null)
  map_public_ip_on_launch = true
  tags                    = merge(local.common_tags, { Name = "${var.name_prefix}-subnet" })
}

resource "aws_route_table" "ceremony" {
  vpc_id = aws_vpc.ceremony.id
  route {
    cidr_block = "0.0.0.0/0"
    gateway_id = aws_internet_gateway.ceremony.id
  }
  tags = merge(local.common_tags, { Name = "${var.name_prefix}-rt" })
}

resource "aws_route_table_association" "ceremony" {
  count          = local.host_count
  subnet_id      = aws_subnet.ceremony[count.index].id
  route_table_id = aws_route_table.ceremony.id
}

resource "aws_security_group" "ceremony_host" {
  name_prefix = "${var.name_prefix}-host-"
  vpc_id      = aws_vpc.ceremony.id
  description = "Outbound-only SG for AWS Nitro Enclave ceremony host (zero inbound ports; access via SSM)"

  egress {
    from_port   = 0
    to_port     = 0
    protocol    = "-1"
    cidr_blocks = ["0.0.0.0/0"]
  }

  tags = local.common_tags
}

# --- Versioned, encrypted S3 bucket for ceremony transcripts & attestations ---

resource "aws_s3_bucket" "artifacts" {
  count         = local.create_bucket ? 1 : 0
  bucket_prefix = "${var.name_prefix}-artifacts-"
  tags          = local.common_tags
}

resource "aws_s3_bucket_public_access_block" "artifacts" {
  count                   = local.create_bucket ? 1 : 0
  bucket                  = aws_s3_bucket.artifacts[0].id
  block_public_acls       = true
  block_public_policy     = true
  ignore_public_acls      = true
  restrict_public_buckets = true
}

resource "aws_s3_bucket_versioning" "artifacts" {
  count  = local.create_bucket ? 1 : 0
  bucket = aws_s3_bucket.artifacts[0].id
  versioning_configuration {
    status = "Enabled"
  }
}

resource "aws_s3_bucket_server_side_encryption_configuration" "artifacts" {
  count  = local.create_bucket ? 1 : 0
  bucket = aws_s3_bucket.artifacts[0].id
  rule {
    apply_server_side_encryption_by_default {
      sse_algorithm = "AES256"
    }
  }
}

# --- Least-privilege IAM role (SSM + ceremony S3 bucket only) ---

resource "aws_iam_role" "ceremony_host" {
  name_prefix = "${var.name_prefix}-${var.region}-"
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Effect    = "Allow"
      Principal = { Service = "ec2.amazonaws.com" }
      Action    = "sts:AssumeRole"
    }]
  })
  tags = local.common_tags
}

resource "aws_iam_role_policy_attachment" "ssm" {
  role       = aws_iam_role.ceremony_host.name
  policy_arn = "arn:aws:iam::aws:policy/AmazonSSMManagedInstanceCore"
}

resource "aws_iam_role_policy" "s3_artifacts" {
  name = "ceremony-s3-artifacts"
  role = aws_iam_role.ceremony_host.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["s3:ListBucket"]
        Resource = local.artifacts_arn
      },
      {
        Effect   = "Allow"
        Action   = ["s3:GetObject", "s3:PutObject"]
        Resource = "${local.artifacts_arn}/*"
      }
    ]
  })
}

resource "aws_iam_instance_profile" "ceremony_host" {
  name_prefix = "${var.name_prefix}-"
  role        = aws_iam_role.ceremony_host.name
}

# --- Nitro Enclave-enabled EC2 host (Amazon Linux 2023) ---

resource "aws_instance" "ceremony_host" {
  count                  = local.host_count
  ami                    = data.aws_ami.ceremony.id
  instance_type          = var.instance_type
  subnet_id              = aws_subnet.ceremony[count.index].id
  vpc_security_group_ids = [aws_security_group.ceremony_host.id]
  iam_instance_profile   = aws_iam_instance_profile.ceremony_host.name

  # Mandatory to launch AWS Nitro Enclaves and expose /dev/nsm + AF_VSOCK.
  enclave_options {
    enabled = true
  }

  metadata_options {
    http_tokens                 = "required"
    http_put_response_hop_limit = 1
  }

  root_block_device {
    volume_size           = var.root_volume_gb
    volume_type           = "gp3"
    iops                  = 3000
    throughput            = 250
    encrypted             = true
    delete_on_termination = true
  }

  user_data = templatefile("${path.module}/bootstrap.sh.tftpl", {
    enclave_memory_mib = var.enclave_memory_mib
    enclave_cpu_count  = var.enclave_cpu_count
    artifacts_bucket   = local.artifacts_name
  })

  tags = merge(local.common_tags, { Name = "${var.name_prefix}-host-${var.region}-${count.index + 1}" })
}
