use sqlx::FromRow;

#[derive(Debug, FromRow)]
pub struct User {
    pub id: String,
    pub username: String,
    pub email: String,
    #[allow(dead_code)]
    pub password_hash: String,
    pub create_at: String,
}
