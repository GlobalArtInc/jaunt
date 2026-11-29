CREATE TABLE service_rejections (
    id TEXT PRIMARY KEY NOT NULL,
    node_id TEXT NOT NULL REFERENCES nodes(id),
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    labels TEXT NOT NULL,
    settings TEXT NOT NULL,
    address_hint TEXT,
    service_id TEXT NOT NULL,
    rejected_by TEXT NOT NULL,
    rejected_at BIGINT NOT NULL,
    last_announced_at BIGINT NOT NULL,
    current INTEGER NOT NULL CHECK (current IN (0, 1)),
    CHECK (kind IN ('kubernetes', 'postgres', 'tcp')),
    UNIQUE (node_id, kind, name, fingerprint)
);

CREATE INDEX service_rejections_node_idx ON service_rejections (node_id, rejected_at, id);

CREATE UNIQUE INDEX service_rejections_current_idx ON service_rejections (node_id, kind, name)
    WHERE current = 1;
