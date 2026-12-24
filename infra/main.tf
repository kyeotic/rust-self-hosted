# The app's infrastructure: a Cloudflare tunnel with Access in front.
# Plan and apply with `just infra-plan` / `just infra-deploy`.
#
# Provider credentials come from the environment (the admin .env, never the container's):
#   aws        AWS_PROFILE or AWS_ACCESS_KEY_ID/AWS_SECRET_ACCESS_KEY (the state backend, and Litestream if it's on)
#   cloudflare CLOUDFLARE_API_TOKEN (Tunnel: Edit, Access: Apps and Policies: Edit, DNS: Edit)
terraform {
  required_version = "~> 1.13" # any 1.x from 1.13; `just infra-validate` checks the oldest
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    cloudflare = {
      source  = "cloudflare/cloudflare"
      version = "~> 4.0"
    }
    random = {
      source  = "hashicorp/random"
      version = "~> 3.0"
    }
  }
  backend "s3" {
    bucket = "terraform-remote-902498034412"
    key    = "myapp" # one per app: two apps with the same key would overwrite each other's state
    region = "us-west-2"
  }
}

provider "cloudflare" {}

data "cloudflare_zone" "root" {
  name = var.root_domain
}

locals {
  app                   = "myapp"
  cloudflare_account_id = var.cloudflare_account_id
  hostname              = "${var.subdomain}.${var.root_domain}"
  public_url            = "https://${local.hostname}"
}
