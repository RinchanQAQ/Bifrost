# Milestone 0 Test Fixtures

This directory holds static fixtures used by the Milestone 0 real-database PoC tests (`tests/mysql55_poc.rs` and `tests/postgres_poc.rs`):

- `load_data_sample.csv`: Sample rows loaded via `LOAD DATA LOCAL INFILE` in PoC Test E to verify whether MySQL 5.5.62 fires `AFTER INSERT` triggers for bulk file loads.
- `utf8mb4_samples.txt`: 3-byte and 4-byte UTF-8 (emoji / CJK) strings used to verify `utf8mb4` storage and round-trip fidelity on MySQL 5.5.62 and PostgreSQL 18.7.
