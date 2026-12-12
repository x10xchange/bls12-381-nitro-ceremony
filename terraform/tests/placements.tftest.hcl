# Terraform >=1.7. Mocked plans only, no AWS credentials or resources.
mock_provider "aws" {
  mock_data "aws_availability_zones" {
    defaults = { names = ["us-east-1a", "us-east-1b", "us-east-1c"] }
  }
}

variables {
  region     = "us-east-1"
  account_id = "123456789012"
}

run "single_kzg_parent" {
  command = plan
  variables {
    ceremony = "kzg"
  }
  assert {
    condition     = length(output.host_ids) == 1 && length(aws_instance.ceremony_host) == 1 && length(aws_subnet.ceremony) == 1 && length(aws_route_table_association.ceremony) == 1
    error_message = "KZG must provision exactly one host and its network."
  }
}

run "groth16_default" {
  command = plan
  assert {
    condition     = length(output.host_ids) == 4 && length(distinct(local.host_zones)) == 3
    error_message = "Keep the four-host Groth16 default."
  }
}

run "reject_kzg_with_groth16_placements" {
  command = plan
  variables {
    ceremony   = "kzg"
    host_zones = ["us-east-1a", "us-east-1b", "us-east-1c", "us-east-1a"]
  }
  expect_failures = [aws_subnet.ceremony]
}

run "reject_groth16_with_single_placement" {
  command = plan
  variables {
    host_zones = ["us-east-1a"]
  }
  expect_failures = [aws_subnet.ceremony]
}
