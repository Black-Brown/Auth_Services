use axum::{Extension, response::IntoResponse};
use sqlx::SqlitePool;

use crate::auth::hash::verify_password;

pub async fn test_registered_password(Extension(pool): Extension<SqlitePool>) -> impl IntoResponse {
    let result = sqlx::query_as::<_, (String,)>("SELECT password_hash FROM users WHERE email = ?")
        .bind("jheinelbrown@gmail.com")
        .fetch_optional(&pool)
        .await;

    match result {
        Ok(Some((hash,))) => {
            let password = "TU_CONTRASEÑA_DE_PRUEBA";

            let verification =
                tokio::task::spawn_blocking(move || verify_password(password, &hash)).await;

            match verification {
                Ok(Ok(true)) => "La contraseña es correcta",
                Ok(Ok(false)) => "La contraseña es incorrecta",
                Ok(Err(_)) => "Error verificando la contraseña",
                Err(_) => "Error ejecutando la tarea",
            }
        }
        Ok(None) => "Usuario no encontrado",
        Err(_) => "Error consultando SQLite",
    }
}
