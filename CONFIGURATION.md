# Bifrost Configuration Guide (`version = 2`)

Bifrost uses TOML configuration (`config.example.toml`) modeled around **nodes**, **node groups**, **directed links**, and **declared logical tables** (`SPEC.md` §§ 2.3, 2.4, 13).

## 1. Topology Model (`[nodes]`, `[links]`, `[pipeline]`)

### Nodes (`[nodes.<node_id>]`)
- Every database endpoint is identified by a stable UTF-8 `<node_id>` (non-empty, `<= 128` bytes, no surrounding whitespace or control characters).
- V1 requires **exactly 2 nodes**: one `driver = "mysql55"` and one `driver = "postgres"`.
- `[nodes.<node_id>].group` is optional and defaults to `<node_id>`. In V1, each group must contain exactly one node (duplicate effective groups are rejected).

### Directed Links (`[links.<link_id>]`)
- Sync direction is configured via directed links instead of a global `pipeline.mode`:
  - `source_node` and `target_node` must reference configured nodes and cannot form a self-loop.
  - `enabled` defaults to `true`.
  - `include_tables` defaults to `["*"]`; `exclude_tables` defaults to `[]`.
  - Optional per-link overrides: `batch_size`, `poll_interval_ms`, `retry_max_attempts` (otherwise inherited from `[pipeline]`).
- V1 allows **at most 2 opposite-direction links** connecting the two nodes, with **at least 1 enabled link**:
  - Enable both `mysql_to_pg` and `pg_to_mysql` for bidirectional replication.
  - Enable only one link (or omit the reverse link) for one-way replication (`mysql -> pg` or `pg -> mysql`).
- V1 rejects >2 nodes, same-direction duplicate links, and V2-reserved link keys (`source_group`, `target_group`, `relay`, `allow_relay`).

### Audit Node (`[pipeline].audit_node`)
- `pipeline.audit_node` specifies where unified conflict audit (`sync_conflict_audit`) is stored.
- In V1, `audit_node` is optional (defaulting to the PostgreSQL node) and **must** reference a `driver = "postgres"` node.

## 2. Table Selection & Foreign-Key Closure (`[tables.<logical_name>]`)

- Every synchronized table must be explicitly declared under `[tables.<logical_name>]` with `mysql_table`, `pg_table`, optional `mysql_schema`/`pg_schema`, and `primary_key`. Undeclared physical tables are never auto-discovered or synchronized in V1.
- `enabled` (default `true`) is a global per-table switch. Setting `enabled = false` disables the table across all links while preserving its mapping for validation and future re-enabling.
- For each link `L`, the effective table set is:
  ```text
  effective(L) = declared_tables ∩ enabled_tables ∩ matches(L.include_tables) − matches(L.exclude_tables)
  ```
  - Patterns support `*` (zero or more characters) and `?` (single character) and match **only declared `[tables]` keys**.
  - `exclude_tables` always wins over `include_tables`.
  - Any `include_tables` or `exclude_tables` entry matching `0` declared tables is rejected as a configuration error (catching typos early).
  - Any enabled link with an empty `effective(L)` is rejected.
- **Static Foreign-Key Closure**: If a table `T` is in `effective(L)`, every parent table listed in `T.depends_on` must also be in `effective(L)` (excluding or disabling a parent table while a child remains active on `L` is rejected).

### Derived Table Sync Shapes & Capture Expectations
- **Bidirectional**: table is in the effective set of both opposite-direction enabled links. Capture triggers are installed on both nodes.
- **One-Way**: table is in the effective set of exactly one enabled link (`source_node -> target_node`). Capture triggers are installed only on `source_node`; the target table is treated as a read-only mirror (local writes on the target side of a one-way table are unsupported in V1).
- **Disabled**: table has `enabled = false` or is not in any enabled link's effective set. No managed capture triggers may remain on either node.
- Configuring `[tables.<t>.conflict]` on a one-way or disabled table emits a warning and is ignored.
- `pipeline.acknowledge_shared_pk_collision_risk` is required only for **bidirectional** tables that generate primary keys on both endpoints (one-way tables do not require acknowledgment).

## 3. CLI Inspection & Migration (`config explain` / `config migrate`)

- Inspect effective per-link tables, derived table sync shapes, per-node capture install/uninstall expectations, and warnings before applying changes:
  ```bash
  bifrost -c config.example.toml config explain
  bifrost -c config.example.toml config explain --json
  ```
- Convert a deprecated `version = 1` config to `version = 2` TOML without overwriting the input file or exposing secrets (`password_env` is preserved; inline passwords are redacted as `[REDACTED]`):
  ```bash
  bifrost -c legacy.toml config migrate --output config.v2.toml
  ```
- Mixing `version = 1` keys (`pipeline.mode`, `pipeline.source`, `pipeline.target`, `tables.<t>.source`, `tables.<t>.target`, `tables.<t>.source_schema`, `tables.<t>.target_schema`) with `version = 2` keys (`links`, `nodes.<id>.group`, `pipeline.audit_node`, `tables.<t>.enabled`, `mysql_table`, `pg_table`, `mysql_schema`, `pg_schema`) in the same file is strictly forbidden.

## 4. V1 Operational Constraints & Upgrade Notes

### One Database per Pipeline (`SPEC.md` §20 N-9)
- In V1, **one database participates in at most one Pipeline**.
- Specifically, MySQL's `sync_capture_versions` table is keyed by `(table_name, key_digest)` without a `pipeline_id` column in V1. Sharing a single database across multiple concurrent Bifrost pipelines is unsupported until V2 adds `pipeline_id` scoping to `sync_capture_versions`.

### Lock Key Upgrade Procedure (`SPEC.md` §20 N-5)
- Starting in Milestone 3.6, MySQL `GET_LOCK` names and PostgreSQL advisory lock keys are derived from the full directed link tuple `(pipeline_id, source_node_id, target_node_id)` rather than `pipeline_id` or `(pipeline_id, source_node_id)` alone.
- **Upgrade requirement**: Before starting an upgraded Bifrost binary against an existing database, **stop all old Bifrost processes first**. Old and new binaries derive different advisory/`GET_LOCK` keys; running both simultaneously would not serialize via the same source lock (though target-side `lease_epoch` fencing still blocks stale commits).
