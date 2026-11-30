use argon2::password_hash;
use axum::{Extension, Json, http::StatusCode};

use jsonwebtoken::crypto::verify;
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::{
    auth::{
        hash::{hash_password, verify_password},
        token::create_token,
    },
    config::AuthConfig,
    models::auth::{LoginRequest, LoginResponse, RegisterRequest, RegisterResponse},
};

pub async fn register_handler(
    Extension(pool): Extension<SqlitePool>,
    Json(payload): Json<RegisterRequest>,
) -> Result<(StatusCode, Json<RegisterResponse>), StatusCode> {
    let user_id = Uuid::new_v4().to_string();
    let password = payload.password;
    let password_hash = tokio::task::spawn_blocking(move || hash_password(&password))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    sqlx::query(
        r#"
        INSERT INTO users (id, username, email, password_hash, create_at)
        VALUES (?, ?, ?, ?, CURRENT_TIMESTAMP)
            
        "#,
    )
    .bind(&user_id)
    .bind(&payload.username)
    .bind(&payload.email)
    .bind(&password_hash)
    .execute(&pool)
    .await
    .map_err(|error| {
        eprint!("Error registrando usuario: {error}");
        if error
            .as_database_error()
            .is_some_and(|db_error| db_error.is_unique_violation())
        {
            StatusCode::CONFLICT
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    })?;

    Ok((
        StatusCode::CREATED,
        Json(RegisterResponse {
            message: "Usuario Registrado correctamente".to_string(),
            user_id,
        }),
    ))
}

pub async fn login_handler(
    Extension(pool): Extension<SqlitePool>,
    Extension(auth_config): Extension<AuthConfig>,
    Json(payload): Json<LoginRequest>,
) -> Result<Json<LoginResponse>, StatusCode> {
    let user = sqlx::query_as::<_, (String, String)>(
        "SELECT id, password_hash FROM users WHERE email = ?",
    )
    .bind(&payload.email)
    .fetch_optional(&pool)
    .await
    .map_err(|error| {
        eprint!("Error buscando usuario: {error}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    let (user_id, password_hash) = user.ok_or(StatusCode::UNAUTHORIZED)?;

    let password = payload.password;

    let is_valid = tokio::task::spawn_blocking(move || verify_password(&password, &password_hash))
        .await
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    if !is_valid {
        return Err(StatusCode::UNAUTHORIZED);
    }

    let user_uuid = Uuid::parse_str(&user_id).map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    let token = create_token(user_uuid, &auth_config.jwt_secret)
        .map_err(|_| StatusCode::INTERNAL_SERVER_ERROR)?;

    Ok(Json(LoginResponse {
        message: "Inicio de sesion exitoso".to_string(),
        token,
    }))
}
