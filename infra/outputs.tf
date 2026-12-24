# Secrets go straight into the runtime env file via `myapp secrets put` (infra/deploy).
output "tunnel_token" {
  value     = cloudflare_zero_trust_tunnel_cloudflared.app.tunnel_token
  sensitive = true
}

output "oidc_client_id" {
  value = var.oidc_client_id
}

output "public_url" {
  value = local.public_url
}

output "oidc_issuer" {
  value = var.oidc_issuer
}

output "auth_allowed_emails" {
  value = join(",", var.access_allowed_emails)
}

# Cloudflare Access's token on every request: its issuer and this app's AUD tag.
output "access_team_domain" {
  value = var.access_team_domain
}

output "access_aud" {
  value = cloudflare_zero_trust_access_application.app.aud
}
