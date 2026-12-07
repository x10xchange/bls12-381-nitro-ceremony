output "instance_id" {
  description = "EC2 instance ID of the first Nitro Enclave ceremony host"
  value       = aws_instance.ceremony_host[0].id
}

output "availability_zone" {
  description = "Availability zone of the first ceremony host"
  value       = local.host_zones[0]
}

output "artifacts_bucket" {
  description = "S3 bucket for ceremony transcripts, receipts, and Nitro attestations"
  value       = local.artifacts_name
}

output "enclave_memory_mib" {
  description = "Memory allocated to the AWS Nitro Enclave (MiB)"
  value       = var.enclave_memory_mib
}

output "enclave_cpu_count" {
  description = "vCPUs allocated to the AWS Nitro Enclave"
  value       = var.enclave_cpu_count
}

output "ssm_command" {
  description = "Command to connect to the first ceremony host via AWS Systems Manager (zero SSH)"
  value       = "aws ssm start-session --region ${var.region} --target ${aws_instance.ceremony_host[0].id}"
}

output "host_ids" {
  description = "Ordered EC2 instance IDs for contribution pairs 1 through 4"
  value       = aws_instance.ceremony_host[*].id
}
