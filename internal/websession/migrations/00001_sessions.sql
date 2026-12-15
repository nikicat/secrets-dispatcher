-- +goose Up
CREATE TABLE sessions (
    name        TEXT    PRIMARY KEY,
    cookie_hash BLOB    NOT NULL UNIQUE,
    created     INTEGER NOT NULL,
    last_seen   INTEGER NOT NULL
) STRICT;

-- +goose Down
DROP TABLE sessions;
