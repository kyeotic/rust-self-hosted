//! JSON types shared by the server's API and the UI, so both sides agree at compile time.

use serde::{Deserialize, Serialize};

/// The body of every error response.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ApiError {
    pub error: String,
}

/// `GET /api/me`: the logged-in user.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Me {
    pub user_id: String,
    pub email: Option<String>,
    pub name: Option<String>,
    /// `oidc`, `none` (local development) or `key` (the internal API).
    pub auth_mode: String,
}
