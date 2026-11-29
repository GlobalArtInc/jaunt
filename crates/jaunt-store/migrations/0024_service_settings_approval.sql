ALTER TABLE services ADD COLUMN in_sync INTEGER NOT NULL DEFAULT 1 CHECK (in_sync IN (0, 1));

ALTER TABLE services ADD COLUMN outcome TEXT CHECK (outcome IN ('rejected', 'removed', 'replaced'));

ALTER TABLE services ADD COLUMN decided_by TEXT;

ALTER TABLE services ADD COLUMN decided_at BIGINT;
