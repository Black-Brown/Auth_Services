use sha2::{Digest, Sha256};
use uuid::Uuid;

pub fn generate_reset_token() -> String {
    Uuid::new_v4().simple().to_string()
}

pub fn hash_reset_token(token: &str) -> String {
    let hash = Sha256::digest(token.as_bytes());

    hash.iter().map(|byte| format!("{byte:02x}")).collect()
}
