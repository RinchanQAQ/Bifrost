//! Database connector layer (`SPEC.md` Sections 4, 5, 7, 8).
//!
//! All database-driver-specific logic is isolated behind connectors so core
//! synchronization logic never directly depends on `mysql_async` or `tokio_postgres`.

pub mod mysql55;
pub mod postgres;
