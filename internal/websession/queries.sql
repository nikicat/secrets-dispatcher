-- name: DeleteExpired :exec
DELETE FROM sessions WHERE last_seen < @expired_before;

-- name: StartSession :exec
INSERT INTO sessions (name, cookie_hash, created, last_seen) VALUES (@name, @cookie_hash, @now, @now)
ON CONFLICT (name) DO UPDATE SET cookie_hash = excluded.cookie_hash,
    created = excluded.created, last_seen = excluded.last_seen;

-- name: LookupSession :one
SELECT name, last_seen FROM sessions WHERE cookie_hash = @cookie_hash AND last_seen >= @expired_before;

-- name: TouchSession :exec
UPDATE sessions SET last_seen = @now WHERE name = @name;

-- name: ListSessions :many
SELECT name, created, last_seen FROM sessions WHERE last_seen >= @expired_before ORDER BY name;

-- name: RevokeSession :execrows
DELETE FROM sessions WHERE name = @name AND last_seen >= @expired_before;
