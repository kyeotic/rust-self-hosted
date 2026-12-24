variable "cloudflare_account_id" {
  description = "infra/deploy passes CLOUDFLARE_ACCOUNT_ID"
  type        = string
}

variable "root_domain" {
  type    = string
  default = "kye.dev"
}

variable "subdomain" {
  type    = string
  default = "myapp"
}

variable "access_allowed_emails" {
  description = "Who may use the app: checked by Cloudflare Access and by the app's own login (set TF_VAR_access_allowed_emails='[\"you@example.com\"]' in .env)"
  type        = list(string)
  validation {
    condition     = length(var.access_allowed_emails) > 0
    error_message = "List at least one email."
  }
}

variable "access_team_domain" {
  description = "The Cloudflare Zero Trust team domain (Access's OIDC callback host)"
  type        = string
  default     = "kyeotek.cloudflareaccess.com"
}

variable "access_idp_name" {
  description = "The name of the Auth0 identity provider that already exists in Cloudflare Access"
  type        = string
  default     = "Auth0"
}

# The login: one Auth0 application shared by every app, so signing in to one signs you in to all.
# It's a public client (PKCE, no secret) and nothing here manages it: it must already allow the
# callback https://<subdomain>.<root domain>/auth/callback.
variable "oidc_issuer" {
  description = "The tenant's custom domain, with a trailing slash: the same one Access's identity provider uses, so the session is shared"
  type        = string
  default     = "https://kyeotek-auth0.kye.dev/"
}

variable "oidc_client_id" {
  description = "The shared Auth0 application (not a secret)"
  type        = string
  default     = "kPB3YPcuUr9WlkBy1vXK3gcSupIy81ao"
}

variable "litestream" {
  description = "Also replicate the database to S3 with Litestream (TF_VAR_litestream=true in .env). Off, the only backup is the homelab's restic run."
  type        = bool
  default     = false
}
