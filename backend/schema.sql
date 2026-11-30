CREATE EXTENSION IF NOT EXISTS pgcrypto;

CREATE TABLE IF NOT EXISTS users (
  id BIGSERIAL PRIMARY KEY,
  google_id TEXT UNIQUE,
  full_name VARCHAR(150),
  phone_number VARCHAR(30) UNIQUE,
  email VARCHAR(255) UNIQUE,
  city VARCHAR(100) DEFAULT 'Addis Ababa',
  profile_image TEXT,
  auth_provider VARCHAR(30) NOT NULL DEFAULT 'google',
  is_verified BOOLEAN DEFAULT FALSE,
  is_active BOOLEAN DEFAULT TRUE,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS categories (
  id SERIAL PRIMARY KEY,
  name VARCHAR(100) UNIQUE NOT NULL,
  icon VARCHAR(20),
  display_order INTEGER DEFAULT 0,
  is_visible BOOLEAN DEFAULT TRUE,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS advertisements (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
  category_id INTEGER REFERENCES categories(id),
  title VARCHAR(200) NOT NULL,
  description TEXT,
  price NUMERIC(14,2),
  currency VARCHAR(10) DEFAULT 'ETB',
  location VARCHAR(200),
  attributes JSONB DEFAULT '{}'::jsonb,
  status VARCHAR(30) DEFAULT 'active',
  is_sponsored BOOLEAN DEFAULT FALSE,
  sponsored_until TIMESTAMPTZ,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS advertisement_images (
  id BIGSERIAL PRIMARY KEY,
  advertisement_id BIGINT NOT NULL REFERENCES advertisements(id) ON DELETE CASCADE,
  image_url TEXT NOT NULL,
  display_order INTEGER DEFAULT 0,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS seller_profiles (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT UNIQUE REFERENCES users(id) ON DELETE CASCADE,
  business_name VARCHAR(150),
  description TEXT,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS saved_advertisements (
  user_id BIGINT REFERENCES users(id) ON DELETE CASCADE,
  advertisement_id BIGINT REFERENCES advertisements(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  PRIMARY KEY (user_id, advertisement_id)
);

-- Seller Messaging
CREATE TABLE IF NOT EXISTS conversations (
  id BIGSERIAL PRIMARY KEY,
  advertisement_id BIGINT NOT NULL REFERENCES advertisements(id) ON DELETE CASCADE,
  buyer_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  seller_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at TIMESTAMPTZ DEFAULT NOW(),
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE (advertisement_id, buyer_id, seller_id)
);

CREATE TABLE IF NOT EXISTS messages (
  id BIGSERIAL PRIMARY KEY,
  conversation_id BIGINT NOT NULL REFERENCES conversations(id) ON DELETE CASCADE,
  sender_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body TEXT NOT NULL,
  is_read BOOLEAN DEFAULT FALSE,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

-- Advertisement Reporting
CREATE TABLE IF NOT EXISTS reports (
  id BIGSERIAL PRIMARY KEY,
  reporter_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  advertisement_id BIGINT NOT NULL REFERENCES advertisements(id) ON DELETE CASCADE,
  reason VARCHAR(100) NOT NULL,
  details TEXT,
  status VARCHAR(30) DEFAULT 'pending',
  created_at TIMESTAMPTZ DEFAULT NOW(),
  UNIQUE (reporter_id, advertisement_id)
);

-- Notifications & Device Push Tokens
CREATE TABLE IF NOT EXISTS notifications (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  type VARCHAR(50) NOT NULL,
  title VARCHAR(150) NOT NULL,
  body TEXT NOT NULL,
  reference_id BIGINT,
  is_read BOOLEAN DEFAULT FALSE,
  created_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS device_tokens (
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  fcm_token TEXT NOT NULL,
  updated_at TIMESTAMPTZ DEFAULT NOW(),
  PRIMARY KEY (user_id, fcm_token)
);

-- Wallet & Future Ad Payment Prep (ETB)
CREATE TABLE IF NOT EXISTS wallets (
  user_id BIGINT PRIMARY KEY REFERENCES users(id) ON DELETE CASCADE,
  balance_etb NUMERIC(14,2) NOT NULL DEFAULT 0.00 CHECK (balance_etb >= 0),
  updated_at TIMESTAMPTZ DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS wallet_transactions (
  id BIGSERIAL PRIMARY KEY,
  user_id BIGINT NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  amount_etb NUMERIC(14,2) NOT NULL,
  type VARCHAR(30) NOT NULL, -- 'deposit', 'sponsor_fee', 'refund'
  provider VARCHAR(50),      -- e.g., 'telebirr', 'chapa', 'internal'
  reference VARCHAR(120) UNIQUE,
  status VARCHAR(30) NOT NULL DEFAULT 'completed',
  created_at TIMESTAMPTZ DEFAULT NOW()
);

INSERT INTO categories (name, icon, display_order)
VALUES
  ('Houses', '', 1),
  ('Cars', '', 2),
  ('Others', '', 3),
  ('Jobs', '', 4),
  ('Sponsored', '', 5),
  ('Service', '', 6),
  ('Wanted', '', 7),
  ('Lost/Found', '', 8),
  ('Free', '', 9)
ON CONFLICT (name) DO NOTHING;

CREATE INDEX IF NOT EXISTS idx_ads_category ON advertisements (category_id);
CREATE INDEX IF NOT EXISTS idx_ads_user ON advertisements (user_id);
CREATE INDEX IF NOT EXISTS idx_ads_status ON advertisements (status);
CREATE INDEX IF NOT EXISTS idx_ads_created ON advertisements (created_at DESC);
CREATE INDEX IF NOT EXISTS idx_images_ad ON advertisement_images (advertisement_id);
CREATE INDEX IF NOT EXISTS idx_conversations_users ON conversations (buyer_id, seller_id);
CREATE INDEX IF NOT EXISTS idx_messages_conversation ON messages (conversation_id, created_at ASC);
CREATE INDEX IF NOT EXISTS idx_notifications_user ON notifications (user_id, created_at DESC);
CREATE INDEX IF NOT EXISTS idx_wallet_tx_user ON wallet_transactions (user_id, created_at DESC);
