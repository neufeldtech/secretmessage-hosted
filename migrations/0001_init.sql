CREATE TABLE IF NOT EXISTS secrets (
    id_hash TEXT PRIMARY KEY NOT NULL,
    ciphertext TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_secrets_expires_at ON secrets (expires_at);
