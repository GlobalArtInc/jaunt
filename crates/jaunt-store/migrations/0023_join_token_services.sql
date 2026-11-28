ALTER TABLE join_tokens ADD COLUMN services TEXT NOT NULL DEFAULT '[]';

CREATE TABLE node_service_allowances (
    node_id TEXT NOT NULL REFERENCES nodes(id),
    kind TEXT NOT NULL,
    name TEXT NOT NULL,
    labels TEXT NOT NULL DEFAULT '{}',
    granted_by TEXT NOT NULL,
    created_at BIGINT NOT NULL,
    PRIMARY KEY (node_id, kind, name),
    CHECK (kind IN ('kubernetes', 'postgres', 'tcp')),
    CHECK (name <> ''),
    CHECK (granted_by <> '')
);
