CREATE TABLE IF NOT EXISTS users (
    id TEXT PRIMARY KEY,
    username TEXT UNIQUE NOT NULL,
    current_challenge TEXT
);

CREATE TABLE IF NOT EXISTS authenticators (
    credentialID TEXT PRIMARY KEY,
    credentialPublicKey TEXT NOT NULL,
    counter INTEGER NOT NULL,
    transports TEXT,
    user_id TEXT NOT NULL,
    FOREIGN KEY (user_id) REFERENCES users(id)
);
