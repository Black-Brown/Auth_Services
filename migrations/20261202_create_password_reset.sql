CREATE TABLE password_reset (
    id TEXT PRIMERY KEY NOT NULL,
    user_id, TEXT NOT NULL,
    token_HASH TEXT NOT NULL UNIQUE,
    experies_at TIMESTAMP NOT NULL,
    used_at TEXT NULL,
    created_at TEXT NOT NULL DEFAULT CURRENT_TIMESTAMP,

    foreign key (user_id) references users(id) ON DELETE CASCADE
);

CREATE INDEX idx_password_reset_user_id ON password_reset(user_id);
