use axum::{Extension, Json, http::StatusCode};

use chrono::{Duration, Utc};
use sqlx::SqlitePool;
use uuid::Uuid;

use crate::{
    auth::{
        hash::{hash_password, verify_password},
        password_reset::{generate_reset_token, hash_reset_token},
        token::create_token,
    },
    config::AuthConfig,
    models::auth::{
        ForgotPasswordRequest, LoginRequest, LoginResponse, RegisterRequest, RegisterResponse,
        ResetPasswordRequest,
    },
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

pub async fn forgot_password(
    Extension(pool): Extension<SqlitePool>,
    Json(payload): Json<ForgotPasswordRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    let email = payload.email.trim().to_lowercase();

    let user = sqlx::query_scalar::<_, String>("SELECT id FROM users WHERE email = ?")
        .bind(&email)
        .fetch_optional(&pool)
        .await;

    let user_id = match user {
        Ok(Some(id)) => {
            println!("Usuario encontrado. Generando recuperación...");
            id
        }

        Ok(None) => {
            println!("Solicitud de recuperación: correo no encontrado.");

            return (
                StatusCode::OK,
                Json(serde_json::json!({
                    "message": "Si el correo está registrado, recibirás instrucciones para restablecer tu contraseña."
                })),
            );
        }

        Err(error) => {
            eprintln!("Error buscando usuario: {error}");

            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "message": "Error interno del servidor"
                })),
            );
        }
    };
    let token = generate_reset_token();
    let token_hash = hash_reset_token(&token);

    let expires_at = (Utc::now() + Duration::hours(1)).to_rfc3339();

    if let Err(error) = sqlx::query("DELETE FROM password_reset WHERE user_id = ?")
        .bind(&user_id)
        .execute(&pool)
        .await
    {
        eprint!("Error eliminando token de restablecimiento de contraseña existente: {error}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "message": "Error interno del servidor"
            })),
        );
    }

    let reset_id = Uuid::new_v4().to_string();

    if let Err(error) = sqlx::query(
        "INSERT INTO password_reset (id, user_id, token_hash, expires_at) VALUES (?, ?, ?, ?)",
    )
    .bind(&reset_id)
    .bind(&user_id)
    .bind(&token_hash)
    .bind(&expires_at)
    .execute(&pool)
    .await
    {
        eprint!("Error insertando token de restablecimiento de contraseña: {error}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "message": "Error interno del servidor"
            })),
        );
    }

    let reset_link = format!("http://localhost:8080/reset-password?token={}", token);

    println!("\n========== PASSWORD RESET ==========");
    println!("{reset_link}");
    println!("====================================\n");

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "message": "Si el correo está registrado, recibirás instrucciones para recuperar tu contraseña."
        })),
    )
}

#[axum::debug_handler]
pub async fn reset_password(
    Extension(pool): Extension<SqlitePool>,
    Json(payload): Json<ResetPasswordRequest>,
) -> (StatusCode, Json<serde_json::Value>) {
    // 1. Calcular el hash del token recibido
    let token_hash = hash_reset_token(&payload.token);

    // 2. Buscar el token en la base de datos
    let reset = sqlx::query_as::<_, (String, String, String, Option<String>)>(
        "SELECT id, user_id, expires_at, used_at
         FROM password_reset
         WHERE token_hash = ?",
    )
    .bind(&token_hash)
    .fetch_optional(&pool)
    .await;

    let (reset_id, user_id, expires_at, used_at) = match reset {
        Ok(Some(data)) => data,
        Ok(None) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "message": "Token inválido o expirado"
                })),
            );
        }
        Err(error) => {
            eprintln!("Error buscando token: {error}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "message": "Error interno del servidor"
                })),
            );
        }
    };

    // 3. Comprobar si el token ya fue utilizado
    if used_at.is_some() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "message": "Este token ya fue utilizado"
            })),
        );
    }

    // 4. Comprobar la expiración
    let expiration = match chrono::DateTime::parse_from_rfc3339(&expires_at) {
        Ok(date) => date.with_timezone(&Utc),
        Err(error) => {
            eprintln!("Error leyendo fecha de expiración: {error}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "message": "Error interno del servidor"
                })),
            );
        }
    };

    if expiration <= Utc::now() {
        return (
            StatusCode::BAD_REQUEST,
            Json(serde_json::json!({
                "message": "El token ha expirado"
            })),
        );
    }

    // 5. Generar el nuevo hash de contraseña con Argon2
    let password = payload.new_password;

    let password_hash = match tokio::task::spawn_blocking(move || hash_password(&password)).await {
        Ok(Ok(hash)) => hash,
        _ => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "message": "Error generando la nueva contraseña"
                })),
            );
        }
    };

    // 6. Actualizar la contraseña e invalidar el token
    let mut tx = match pool.begin().await {
        Ok(tx) => tx,
        Err(error) => {
            eprintln!("Error iniciando transacción: {error}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "message": "Error interno del servidor"
                })),
            );
        }
    };

    let token_used = sqlx::query(
        "UPDATE password_reset
         SET used_at = CURRENT_TIMESTAMP
         WHERE id = ? AND used_at IS NULL",
    )
    .bind(&reset_id)
    .execute(&mut *tx)
    .await;

    match token_used {
        Ok(result) if result.rows_affected() == 1 => {}
        Ok(_) => {
            return (
                StatusCode::BAD_REQUEST,
                Json(serde_json::json!({
                    "message": "Este token ya fue utilizado"
                })),
            );
        }
        Err(error) => {
            eprintln!("Error invalidando token: {error}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "message": "Error interno del servidor"
                })),
            );
        }
    }

    let update_user = sqlx::query("UPDATE users SET password_hash = ? WHERE id = ?")
        .bind(&password_hash)
        .bind(&user_id)
        .execute(&mut *tx)
        .await;

    match update_user {
        Ok(result) if result.rows_affected() == 1 => {}
        Ok(_) => {
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "message": "No se pudo actualizar el usuario"
                })),
            );
        }
        Err(error) => {
            eprintln!("Error actualizando contraseña: {error}");
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(serde_json::json!({
                    "message": "Error interno del servidor"
                })),
            );
        }
    }

    if let Err(error) = tx.commit().await {
        eprintln!("Error confirmando transacción: {error}");
        return (
            StatusCode::INTERNAL_SERVER_ERROR,
            Json(serde_json::json!({
                "message": "Error interno del servidor"
            })),
        );
    }

    (
        StatusCode::OK,
        Json(serde_json::json!({
            "message": "Contraseña actualizada correctamente"
        })),
    )
}
