use axum::routing::post;
use axum::{Extension, Router, response::IntoResponse, routing::get};
use sqlx::SqlitePool;
use std::{net::SocketAddr, sync::Arc};

mod auth;
mod config;
mod database;
mod extrator;
mod handlers;
mod models;

use config::AuthConfig;
use handlers::auth_handler::{forgot_password, login_handler, register_handler, reset_password};
use handlers::hash_handler::test_registered_password;
use handlers::user_handler::{get_current_user, update_profile};

#[tokio::main]

async fn main() {
    dotenvy::dotenv().ok();

    let secret = std::env::var("JWT_SECRET").expect("JWT_SECRET no esta configurado");

    let auth_config = AuthConfig {
        jwt_secret: Arc::from(secret),
    };

    let pool: SqlitePool = database::connect_database().await;

    sqlx::migrate!("./migrations")
        .run(&pool)
        .await
        .expect("Error al ejecutar la migracion");

    let port = 8080;
    let addr = SocketAddr::from(([0, 0, 0, 0], port));

    let listener = tokio::net::TcpListener::bind(addr)
        .await
        .unwrap_or_else(|e| {
            panic!("Failed to bind to {}: {}", addr, e);
        });

    let router = Router::new()
        .route("/", get(root_handler).post(post_handler))
        .route("/api/auth/register", post(register_handler))
        .route("/api/auth/login", post(login_handler))
        .route("/api/auth/forgot-password", post(forgot_password))
        .route("/api/auth/reset-password", post(reset_password))
        .route("/api/users/me", get(get_current_user).put(update_profile))
        .route("/api/test-password", post(test_registered_password))
        .layer(Extension(pool))
        .layer(Extension(auth_config));

    println!("listener on {}", listener.local_addr().unwrap());

    axum::serve(listener, router)
        .await
        .expect("Error ejecutando el servidor")
}

async fn root_handler() -> impl IntoResponse {
    println!("Procesing root handler");

    String::from("Auth Services")
}

async fn post_handler() -> impl IntoResponse {
    println!("Procesing Post handler");

    String::from("POST: Auth Services")
}
