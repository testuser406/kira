-- v1.20: private mode for share links (aliases for users, searches/URLs/titles hidden).
ALTER TABLE report_shares ADD COLUMN IF NOT EXISTS private boolean NOT NULL DEFAULT false;
