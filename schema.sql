-- Nexora backend standalone schema (Node.js SQLite version).
-- The Rust version persists the same logical models in its own single-file redb database.
PRAGMA journal_mode = WAL;
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS users (
  username   TEXT PRIMARY KEY,
  salt       TEXT NOT NULL,
  hash       TEXT NOT NULL,
  plan       TEXT NOT NULL DEFAULT 'free',
  created_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS devices (
  username   TEXT NOT NULL,
  device_id  TEXT NOT NULL,
  name       TEXT NOT NULL,
  platform   TEXT NOT NULL,
  version    TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  last_seen  INTEGER NOT NULL,
  PRIMARY KEY (username, device_id)
);

CREATE TABLE IF NOT EXISTS commands (
  id            TEXT PRIMARY KEY,
  username      TEXT NOT NULL,
  target_device TEXT NOT NULL,
  body          TEXT NOT NULL,
  created_at    INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_commands_target ON commands (username, target_device, created_at);
CREATE INDEX IF NOT EXISTS idx_devices_user ON devices (username, last_seen DESC);
