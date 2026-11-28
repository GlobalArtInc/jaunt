ALTER TABLE nodes ADD COLUMN last_seen_at BIGINT;

CREATE INDEX nodes_approved_by_idx ON nodes (approved_by);

CREATE INDEX join_tokens_created_at_id_idx ON join_tokens (created_at, id);

CREATE INDEX join_tokens_created_by_idx ON join_tokens (created_by);

CREATE INDEX services_state_node_id_idx ON services (state, node_id);
