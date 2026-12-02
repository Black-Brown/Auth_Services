use axum::{Extension, Json, http::StatusCode};

use serde::Serialize;
use sqlx::SqlitePool;

use crate::{extrator::AuthUser, models::auth::UpdateProfileRequest, models::user::User};

#[derive(Debug, Serialize)]
pub struct UserResponse {
    pub id: String,
    pub username: String,
    pub email: String,
    pub create_at: String,
}

pub async fn get_current_user(
    auth_user: AuthUser,
    Extension(pool): Extension<SqlitePool>,
) -> Result<Json<UserResponse>, StatusCode> {
    let user_id = auth_user.user_id.to_string();

    let user = sqlx::query_as::<_, User>(
        r#"
        SELECT id, username, email, password_hash, create_at
        FROM users
        WHERE id = ?
        "#,
    )
    .bind(&user_id)
    .fetch_optional(&pool)
    .await
    .map_err(|error| {
        eprintln!("Error al obtener el usuario: {error}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?
    .ok_or(StatusCode::NOT_FOUND)?;

    Ok(Json(UserResponse {
        id: user.id,
        username: user.username,
        email: user.email,
        create_at: user.create_at,
    }))
}

pub async fn update_profile(
    auth_user: AuthUser,
    Extension(pool): Extension<SqlitePool>,
    Json(payload): Json<UpdateProfileRequest>,
) -> Result<Json<UserResponse>, StatusCode> {
    let user_id = auth_user.user_id.to_string();

    // Limpiar los datos recibidos
    let username = payload.username.map(|value| value.trim().to_string());
    let email = payload.email.map(|value| value.trim().to_lowercase());

    // Comprobar que se envió al menos un campo
    if username.is_none() && email.is_none() {
        return Err(StatusCode::BAD_REQUEST);
    }

    // Validar username
    if let Some(ref username) = username
        && (username.chars().count() < 3 || username.chars().count() > 20)
    {
        return Err(StatusCode::BAD_REQUEST);
    }

    // Validar email
    if let Some(ref email) = email {
        let Some((local, domain)) = email.split_once('@') else {
            return Err(StatusCode::BAD_REQUEST);
        };

        if local.is_empty()
            || !domain.contains('.')
            || domain.starts_with('.')
            || domain.ends_with('.')
        {
            return Err(StatusCode::BAD_REQUEST);
        }
    }

    // Comprobar si el correo pertenece a otro usuario
    if let Some(ref email) = email {
        let email_exists: bool = sqlx::query_scalar(
            r#"
            SELECT EXISTS(
                SELECT 1 FROM users
                WHERE email = ? AND id != ?
            )
            "#,
        )
        .bind(email)
        .bind(&user_id)
        .fetch_one(&pool)
        .await
        .map_err(|error| {
            eprintln!("Error al verificar el correo: {error}");
            StatusCode::INTERNAL_SERVER_ERROR
        })?;

        if email_exists {
            return Err(StatusCode::CONFLICT);
        }
    }

    // Actualizar únicamente los campos enviados
    let result = sqlx::query(
        r#"
        UPDATE users
        SET
            username = COALESCE(?, username),
            email = COALESCE(?, email)
        WHERE id = ?
        "#,
    )
    .bind(username.as_deref())
    .bind(email.as_deref())
    .bind(&user_id)
    .execute(&pool)
    .await
    .map_err(|error| {
        eprintln!("Error al actualizar el perfil: {error}");

        if error
            .as_database_error()
            .is_some_and(|db_error| db_error.is_unique_violation())
        {
            StatusCode::CONFLICT
        } else {
            StatusCode::INTERNAL_SERVER_ERROR
        }
    })?;

    if result.rows_affected() == 0 {
        return Err(StatusCode::NOT_FOUND);
    }

    // Obtener el perfil actualizado
    let user = sqlx::query_as::<_, User>(
        r#"
        SELECT id, username, email, password_hash, create_at
        FROM users
        WHERE id = ?
        "#,
    )
    .bind(&user_id)
    .fetch_one(&pool)
    .await
    .map_err(|error| {
        eprintln!("Error al obtener el perfil actualizado: {error}");
        StatusCode::INTERNAL_SERVER_ERROR
    })?;

    Ok(Json(UserResponse {
        id: user.id,
        username: user.username,
        email: user.email,
        create_at: user.create_at,
    }))
}
