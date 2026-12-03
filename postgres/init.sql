-- Milestone 0 PostgreSQL 18.7 initialization script
-- UTF8 database, dedicated mirror schema, unique indexes, and foreign keys.

CREATE SCHEMA IF NOT EXISTS mirror AUTHORIZATION bifrost_sync;

-- SPEC.md Section 3.4: Target idempotency deduplication table
CREATE TABLE IF NOT EXISTS mirror.sync_applied_events (
    pipeline_id TEXT NOT NULL,
    source_node_id TEXT NOT NULL,
    event_id BIGINT NOT NULL,
    applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    PRIMARY KEY (pipeline_id, source_node_id, event_id)
);

-- Single-PK mirror table
CREATE TABLE IF NOT EXISTS mirror.poc_items (
    id NUMERIC(20, 0) NOT NULL,
    name VARCHAR(128) NOT NULL,
    amount NUMERIC(18, 4) NOT NULL DEFAULT 0.0000,
    updated_at TIMESTAMP WITHOUT TIME ZONE NOT NULL,
    PRIMARY KEY (id)
);

-- Composite-PK mirror table
CREATE TABLE IF NOT EXISTS mirror.poc_composite_items (
    tenant_id BIGINT NOT NULL,
    item_code VARCHAR(64) NOT NULL,
    label VARCHAR(128) NOT NULL,
    payload BYTEA NULL,
    PRIMARY KEY (tenant_id, item_code)
);

-- Parent & child mirror tables with unique index and matching FK actions
CREATE TABLE IF NOT EXISTS mirror.poc_parents (
    id BIGINT NOT NULL,
    code VARCHAR(64) NOT NULL,
    title VARCHAR(128) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT uq_poc_parents_code UNIQUE (code)
);

CREATE TABLE IF NOT EXISTS mirror.poc_children_cascade (
    id BIGINT NOT NULL,
    parent_id BIGINT NOT NULL,
    note VARCHAR(128) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT fk_children_cascade_parent
        FOREIGN KEY (parent_id) REFERENCES mirror.poc_parents (id)
        ON DELETE CASCADE
        ON UPDATE CASCADE
);

CREATE TABLE IF NOT EXISTS mirror.poc_children_set_null (
    id BIGINT NOT NULL,
    parent_id BIGINT NULL,
    note VARCHAR(128) NOT NULL,
    PRIMARY KEY (id),
    CONSTRAINT fk_children_set_null_parent
        FOREIGN KEY (parent_id) REFERENCES mirror.poc_parents (id)
        ON DELETE SET NULL
);

CREATE INDEX IF NOT EXISTS idx_mirror_children_cascade_parent
    ON mirror.poc_children_cascade (parent_id);

CREATE INDEX IF NOT EXISTS idx_mirror_children_set_null_parent
    ON mirror.poc_children_set_null (parent_id);
