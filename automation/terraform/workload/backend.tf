terraform {
  backend "s3" {
    region       = "us-east-1"
    key          = "project1/workload/terraform.tfstate"
    encrypt      = true
    use_lockfile = true
  }
}
