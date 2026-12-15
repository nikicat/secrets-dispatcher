-- +goose Up
CREATE TABLE push_subscriptions (
    session  TEXT PRIMARY KEY REFERENCES sessions (name) ON DELETE CASCADE,
    endpoint TEXT NOT NULL,
    p256dh   TEXT NOT NULL,
    auth     TEXT NOT NULL
) STRICT;

-- +goose Down
DROP TABLE push_subscriptions;
