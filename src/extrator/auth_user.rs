use axum::{
    extract::FromRequestParts,
    http::{StatusCode, header::AUTHORIZATION, request::Parts},
    response::{IntoResponse, Response},
};

use uuid::Uuid;

use crate::{auth::token::verify_token, config::AuthConfig};

#[derive(Debug, Clone)]
pub struct AuthUser {
    pub user_id: Uuid,
}

impl<S> FromRequestParts<S> for AuthUser
where
    S: Send + Sync,
{
    type Rejection = Response;

    async fn from_request_parts(parts: &mut Parts, _state: &S) -> Result<Self, Self::Rejection> {
        let config = parts.extensions.get::<AuthConfig>().ok_or_else(|| {
            println!("ERROR: No se recibió Authorization");
            StatusCode::INTERNAL_SERVER_ERROR.into_response()
        })?;

        let auth_header = parts.headers.get(AUTHORIZATION).ok_or_else(|| {
            print!("ERROR: No resivio Authorization");
            StatusCode::UNAUTHORIZED.into_response()
        })?;

        let auth_header = auth_header.to_str().map_err(|_| {
            print!("ERROR: Header Authorization Invalido");
            StatusCode::UNAUTHORIZED.into_response()
        })?;

        let token = auth_header.strip_prefix("Bearer ").ok_or({
            print!("ERROR: No se encontro el prefijo Bearer");
            StatusCode::UNAUTHORIZED.into_response()
        })?;

        let claims = verify_token(token, &config.jwt_secret).map_err(|error| {
            println!("ERROR validando JWT: {error:?}");
            StatusCode::UNAUTHORIZED.into_response()
        })?;

        let user_id =
            Uuid::parse_str(&claims.sub).map_err(|_| StatusCode::UNAUTHORIZED.into_response())?;

        Ok(AuthUser { user_id })
    }
}
