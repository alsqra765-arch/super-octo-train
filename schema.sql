-- Games Folder Authoritative Database Schema (PostgreSQL 16+)
CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS users (
  id            UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  email         TEXT UNIQUE,
  username      TEXT NOT NULL,
  username_norm TEXT NOT NULL UNIQUE,
  nickname      TEXT NOT NULL,
  password_hash TEXT NOT NULL,
  is_admin      BOOLEAN NOT NULL DEFAULT FALSE,
  gems          INTEGER NOT NULL DEFAULT 0,
  created_at    TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  last_seen_at  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE INDEX IF NOT EXISTS idx_users_username_norm ON users (username_norm);
CREATE INDEX IF NOT EXISTS idx_users_nickname_lower ON users (LOWER(nickname));

CREATE TABLE IF NOT EXISTS friend_requests (
  id         UUID PRIMARY KEY DEFAULT gen_random_uuid(),
  from_uid   UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  to_uid     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  status     TEXT NOT NULL DEFAULT 'pending' CHECK (status IN ('pending', 'accepted', 'rejected', 'cancelled')),
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (from_uid <> to_uid),
  UNIQUE (from_uid, to_uid)
);

CREATE INDEX IF NOT EXISTS idx_fr_to_status   ON friend_requests (to_uid, status);
CREATE INDEX IF NOT EXISTS idx_fr_from_status ON friend_requests (from_uid, status);

-- Canonical undirected friendship pair: always store LEAST(u1, u2) as user_a
CREATE TABLE IF NOT EXISTS friends (
  user_a     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  user_b     UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CHECK (user_a < user_b),
  PRIMARY KEY (user_a, user_b)
);

CREATE INDEX IF NOT EXISTS idx_friends_b ON friends (user_b);

CREATE TABLE IF NOT EXISTS device_tokens (
  uid        UUID NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  fcm_token  TEXT NOT NULL,
  platform   TEXT NOT NULL DEFAULT 'android',
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (uid, fcm_token)
);

-- Authoritative per-game global sound effects (broadcasted to ALL users)
CREATE TABLE IF NOT EXISTS game_sfx (
  game_key   TEXT NOT NULL,
  event_key  TEXT NOT NULL,
  file_url   TEXT NOT NULL,
  updated_by UUID REFERENCES users(id) ON DELETE SET NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  PRIMARY KEY (game_key, event_key)
);
