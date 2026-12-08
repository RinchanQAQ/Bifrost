# Bifrost

A lightweight, pluggable SymmetricDS alternative in Rust for cross-version, heterogeneous database replication (MySQL 5.5 ↔ PostgreSQL 18.7).

## Configuration (`version = 2`)

Bifrost uses `version = 2` TOML configurations built around `[nodes.<id>]`, `[links.<id>]`, and `[tables.<logical_name>]`. See [CONFIGURATION.md](CONFIGURATION.md) and [config.example.toml](config.example.toml) for the complete specification.

### Quick CLI Commands

```bash
# Validate configuration syntax, topology, table selection, and type mappings
bifrost -c config.example.toml validate-config

# Inspect resolved per-link tables, sync shapes, capture expectations, and warnings
bifrost -c config.example.toml config explain
bifrost -c config.example.toml config explain --json

# Migrate a deprecated version = 1 config to version = 2 (never overwrites input)
bifrost -c legacy.v1.toml config migrate --output config.v2.toml
```

### Operational Notes (V1)

- **One database per pipeline (`SPEC.md` §20 N-9)**: In V1, a database instance/schema participates in at most one Bifrost pipeline.
- **Upgrade lock derivation (`SPEC.md` §20 N-5)**: Source lock names/keys are derived from `(pipeline_id, source_node_id, target_node_id)`. Stop any running pre-upgrade Bifrost process before starting the upgraded binary.
