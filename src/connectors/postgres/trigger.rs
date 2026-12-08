//! Transactional PostgreSQL row capture and trigger ownership verification.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write;
use std::time::Duration;

use sha2::{Digest, Sha256};
use tokio_postgres::Transaction;

use crate::core::conflict::PeerImageEvidence;
use crate::core::errors::{SyncError, SyncResult};
use crate::core::models::{MAX_PK_CONTENT_BYTES, PK_PAYLOAD_VERSION, TableCaptureMode};
use crate::core::row_payload::{EXTERNAL_DIGEST_BYTES, ROW_PAYLOAD_VERSION, RowTypeTag};

use super::PostgresConnector;
use super::outbox::{
    MAX_INLINE_ROW, PgCaptureTable, PgSourceScope, ROW_STATE_TABLE, byte_literal, text_literal,
};
use super::pool::run_pg;
use super::schema::{
    OUTBOX_META_TABLE, OUTBOX_TABLE, PIPELINE_STATE_TABLE, TRIGGER_REGISTRY_TABLE,
    quote_pg_identifier, quote_qualified_pg_table, validate_node_id_lease, validate_scope_id_lease,
};

const TRIGGER_NAME: &str = "bifrost_capture_v1";
pub(crate) const OUTBOX_OWNER_TABLE: &str = "sync_pg_outbox_owner";
const CAPTURE_LAYOUT_TABLE: &str = "sync_pg_capture_layout";

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PgTriggerStatus {
    Absent,
    Installed,
    Conflict(String),
}

/// A managed capture trigger entry observed in `sync_trigger_registry` and/or `pg_trigger`
/// (`SPEC.md` §7.3, §8.5, §20 T-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgManagedTriggerEntry {
    pub trigger_schema: String,
    pub table_schema: String,
    pub table_name: String,
    pub trigger_name: String,
    pub function_schema: String,
    pub function_name: String,
    pub in_registry: bool,
    pub in_catalog: bool,
}

/// Capture-set inspection report detailing expected table statuses, missing expected triggers,
/// conflicts, and any residual managed triggers on unselected tables (`SPEC.md` §9.7, §20 T-3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PgCaptureSetInspection {
    pub expected: BTreeMap<(String, String), PgTriggerStatus>,
    pub missing_expected: Vec<(String, String)>,
    pub conflicts: BTreeMap<(String, String), String>,
    pub residual_managed: Vec<PgManagedTriggerEntry>,
}

impl PgCaptureSetInspection {
    pub fn is_clean(&self) -> bool {
        self.missing_expected.is_empty()
            && self.conflicts.is_empty()
            && self.residual_managed.is_empty()
            && self
                .expected
                .values()
                .all(|status| *status == PgTriggerStatus::Installed)
    }
}

#[derive(Clone)]
pub struct PgTriggerManager {
    connector: PostgresConnector,
    scope: PgSourceScope,
    apply_role: String,
}

/// A private snapshot of a layout verified against an owned, installed capture.
#[derive(Debug, Clone)]
pub struct PgVerifiedCapture {
    table: PgCaptureTable,
    scope: PgSourceScope,
    managed_schema: String,
    apply_role: String,
}

impl PgVerifiedCapture {
    pub(crate) fn table(&self) -> &PgCaptureTable {
        &self.table
    }

    pub(crate) fn matches_source(&self, schema: &str, scope: &PgSourceScope) -> bool {
        self.managed_schema == schema && &self.scope == scope
    }

    pub(crate) async fn verify_in(
        &self,
        tx: &Transaction<'_>,
        timeout: Duration,
    ) -> SyncResult<()> {
        self.scope.validate()?;
        let spec = CaptureSpec::load(
            tx,
            timeout,
            &self.managed_schema,
            &self.scope,
            &self.table,
            &self.apply_role,
            CaptureLock::Read,
        )
        .await?;
        require_installed(spec.inspect(tx, timeout).await?)
    }
}

impl PgTriggerManager {
    pub fn new(
        connector: PostgresConnector,
        scope: PgSourceScope,
        apply_role: String,
    ) -> SyncResult<Self> {
        scope.validate()?;
        quote_pg_identifier(&apply_role)?;
        Ok(Self {
            connector,
            scope,
            apply_role,
        })
    }

    pub async fn inspect(&self, table: &PgCaptureTable) -> SyncResult<PgTriggerStatus> {
        self.lifecycle(table, Lifecycle::Inspect).await
    }

    pub async fn install(&self, table: &PgCaptureTable) -> SyncResult<PgVerifiedCapture> {
        let status = self.lifecycle(table, Lifecycle::Install).await?;
        self.verified_capture(table, status)
    }

    pub async fn verify(&self, table: &PgCaptureTable) -> SyncResult<PgVerifiedCapture> {
        self.verified_capture(table, self.lifecycle(table, Lifecycle::Verify).await?)
    }

    pub async fn uninstall(&self, table: &PgCaptureTable) -> SyncResult<()> {
        match self.lifecycle(table, Lifecycle::Uninstall).await? {
            PgTriggerStatus::Absent => Ok(()),
            status => require_installed(status),
        }
    }

    /// Inspects the expected capture set alongside `sync_trigger_registry` and `pg_trigger`,
    /// reporting missing expected triggers, conflicts, and residual managed triggers on unselected
    /// tables (`SPEC.md` §7.3, §8.5, §9.7, §20 T-3).
    pub async fn inspect_capture_set(
        &self,
        tables: &[PgCaptureTable],
    ) -> SyncResult<PgCaptureSetInspection> {
        validate_capture_set_tables(tables)?;
        let mut connection = self.connector.connect_install().await?;
        let timeout = connection.query_timeout();
        let tx = run_pg(
            timeout,
            "start capture-set inspection",
            connection.transaction(),
        )
        .await?;
        let inspection = self.inspect_capture_set_in_tx(&tx, timeout, tables).await?;
        run_pg(timeout, "finish capture-set inspection", tx.commit()).await?;
        Ok(inspection)
    }

    /// Verifies that every expected table has an owned, matching capture trigger and NO residual
    /// managed triggers remain on unselected tables (`SPEC.md` §2.4 #6, §7.3, §20 T-3).
    /// Never auto-drops residual triggers.
    pub async fn verify_capture_set(
        &self,
        tables: &[PgCaptureTable],
    ) -> SyncResult<Vec<PgVerifiedCapture>> {
        validate_capture_set_tables(tables)?;
        let mut connection = self.connector.connect_install().await?;
        let timeout = connection.query_timeout();
        let tx = run_pg(
            timeout,
            "start capture-set verification",
            connection.transaction(),
        )
        .await?;
        let inspection = self.inspect_capture_set_in_tx(&tx, timeout, tables).await?;
        ensure_capture_set_clean(&inspection)?;
        let managed_schema = self.connector.pool().managed_schema();
        for table in tables {
            let spec = CaptureSpec::load(
                &tx,
                timeout,
                managed_schema,
                &self.scope,
                table,
                &self.apply_role,
                CaptureLock::Read,
            )
            .await?;
            spec.verify_existing_rows(&tx, timeout).await?;
        }
        run_pg(timeout, "commit capture-set verification", tx.commit()).await?;
        Ok(tables
            .iter()
            .map(|table| PgVerifiedCapture {
                table: table.clone(),
                scope: self.scope.clone(),
                managed_schema: managed_schema.to_owned(),
                apply_role: self.apply_role.clone(),
            })
            .collect())
    }

    /// Installs capture triggers strictly for the selected `tables` (each with its own
    /// `TableCaptureMode`), preserving business trigger conflict protection and NEVER
    /// auto-dropping residual managed triggers on unselected tables (`SPEC.md` §7.3, §20 T-3).
    pub async fn install_capture_set(
        &self,
        tables: &[PgCaptureTable],
    ) -> SyncResult<Vec<PgVerifiedCapture>> {
        validate_capture_set_tables(tables)?;
        if tables.is_empty() {
            return Ok(Vec::new());
        }
        let mut connection = self.connector.connect_install().await?;
        let timeout = connection.query_timeout();
        let tx = run_pg(
            timeout,
            "start capture-set installation",
            connection.transaction(),
        )
        .await?;
        let managed_schema = self.connector.pool().managed_schema();
        let mut verified = Vec::with_capacity(tables.len());
        for table in tables {
            let spec = CaptureSpec::load(
                &tx,
                timeout,
                managed_schema,
                &self.scope,
                table,
                &self.apply_role,
                CaptureLock::Maintenance,
            )
            .await?;
            let state = spec.inspect(&tx, timeout).await?;
            match &state {
                PgTriggerStatus::Absent => {
                    spec.verify_existing_rows(&tx, timeout).await?;
                    spec.install(&tx, timeout).await?;
                    let post = spec.inspect(&tx, timeout).await?;
                    require_installed(post)?;
                    spec.verify_owner(&tx, timeout).await?;
                }
                PgTriggerStatus::Installed => {
                    spec.verify_existing_rows(&tx, timeout).await?;
                    spec.verify_owner(&tx, timeout).await?;
                }
                PgTriggerStatus::Conflict(reason) => {
                    return Err(SyncError::SchemaMismatch(reason.clone()));
                }
            }
            verified.push(PgVerifiedCapture {
                table: table.clone(),
                scope: self.scope.clone(),
                managed_schema: managed_schema.to_owned(),
                apply_role: self.apply_role.clone(),
            });
        }
        run_pg(timeout, "commit capture-set installation", tx.commit()).await?;
        Ok(verified)
    }

    /// Uninstalls verified managed capture triggers strictly for the specified `tables`
    /// (`SPEC.md` §7.3, §9.7, §20 T-3). Never drops unverified or business triggers.
    pub async fn uninstall_capture_set(&self, tables: &[PgCaptureTable]) -> SyncResult<()> {
        validate_capture_set_tables(tables)?;
        if tables.is_empty() {
            return Ok(());
        }
        let mut connection = self.connector.connect_install().await?;
        let timeout = connection.query_timeout();
        let tx = run_pg(
            timeout,
            "start capture-set uninstallation",
            connection.transaction(),
        )
        .await?;
        let managed_schema = self.connector.pool().managed_schema();
        for table in tables {
            let spec = CaptureSpec::load(
                &tx,
                timeout,
                managed_schema,
                &self.scope,
                table,
                &self.apply_role,
                CaptureLock::Maintenance,
            )
            .await?;
            match spec.inspect(&tx, timeout).await? {
                PgTriggerStatus::Absent => {}
                PgTriggerStatus::Installed => {
                    spec.uninstall(&tx, timeout).await?;
                }
                PgTriggerStatus::Conflict(reason) => {
                    return Err(SyncError::SchemaMismatch(reason));
                }
            }
        }
        run_pg(timeout, "commit capture-set uninstallation", tx.commit()).await?;
        Ok(())
    }

    async fn inspect_capture_set_in_tx(
        &self,
        tx: &Transaction<'_>,
        timeout: Duration,
        tables: &[PgCaptureTable],
    ) -> SyncResult<PgCaptureSetInspection> {
        let managed_schema = self.connector.pool().managed_schema();
        let registry = quote_qualified_pg_table(managed_schema, TRIGGER_REGISTRY_TABLE)?;
        run_pg(
            timeout,
            "lock trigger registry for capture-set inspection",
            tx.batch_execute(&format!(
                "SET LOCAL search_path = pg_catalog, pg_temp;
                 LOCK TABLE ONLY {registry} IN ACCESS SHARE MODE"
            )),
        )
        .await?;

        let mut expected = BTreeMap::new();
        let mut missing_expected = Vec::new();
        let mut conflicts = BTreeMap::new();
        let mut expected_keys = BTreeSet::new();
        for table in tables {
            let key = (table.schema.clone(), table.table.clone());
            expected_keys.insert(key.clone());
            let spec = CaptureSpec::load(
                tx,
                timeout,
                managed_schema,
                &self.scope,
                table,
                &self.apply_role,
                CaptureLock::Read,
            )
            .await?;
            let status = spec.inspect(tx, timeout).await?;
            match &status {
                PgTriggerStatus::Absent => missing_expected.push(key.clone()),
                PgTriggerStatus::Conflict(reason) => {
                    conflicts.insert(key.clone(), reason.clone());
                }
                PgTriggerStatus::Installed => {}
            }
            expected.insert(key, status);
        }

        let reg_rows = run_pg(
            timeout,
            "list registered PostgreSQL managed capture triggers",
            tx.query(
                &format!(
                    "SELECT trigger_schema, table_schema, table_name, trigger_name, function_schema, function_name
                     FROM {registry}
                     ORDER BY table_schema, table_name, trigger_name"
                ),
                &[],
            ),
        )
        .await?;
        let cat_rows = run_pg(
            timeout,
            "list catalog PostgreSQL managed capture triggers",
            tx.query(
                "SELECT n.nspname AS table_schema, c.relname AS table_name, t.tgname,
                        pn.nspname AS function_schema, p.proname AS function_name
                 FROM pg_trigger t
                 JOIN pg_class c ON c.oid = t.tgrelid
                 JOIN pg_namespace n ON n.oid = c.relnamespace
                 JOIN pg_proc p ON p.oid = t.tgfoid
                 JOIN pg_namespace pn ON pn.oid = p.pronamespace
                 WHERE NOT t.tgisinternal
                   AND (t.tgname = $1 OR (pn.nspname = $2 AND p.proname LIKE 'bifrost\\_capture\\_%' ESCAPE '\\'))
                 ORDER BY n.nspname, c.relname, t.tgname",
                &[&TRIGGER_NAME, &managed_schema],
            ),
        )
        .await?;

        let mut merged: BTreeMap<(String, String, String), PgManagedTriggerEntry> = BTreeMap::new();
        for row in reg_rows {
            let trigger_schema: String = row.get(0);
            let table_schema: String = row.get(1);
            let table_name: String = row.get(2);
            let trigger_name: String = row.get(3);
            let function_schema: String = row.get(4);
            let function_name: String = row.get(5);
            if expected_keys.contains(&(table_schema.clone(), table_name.clone())) {
                continue;
            }
            merged.insert(
                (table_schema.clone(), table_name.clone(), trigger_name.clone()),
                PgManagedTriggerEntry {
                    trigger_schema,
                    table_schema,
                    table_name,
                    trigger_name,
                    function_schema,
                    function_name,
                    in_registry: true,
                    in_catalog: false,
                },
            );
        }
        for row in cat_rows {
            let table_schema: String = row.get(0);
            let table_name: String = row.get(1);
            let trigger_name: String = row.get(2);
            let function_schema: String = row.get(3);
            let function_name: String = row.get(4);
            if expected_keys.contains(&(table_schema.clone(), table_name.clone())) {
                continue;
            }
            merged
                .entry((table_schema.clone(), table_name.clone(), trigger_name.clone()))
                .and_modify(|entry| {
                    entry.in_catalog = true;
                })
                .or_insert_with(|| PgManagedTriggerEntry {
                    trigger_schema: table_schema.clone(),
                    table_schema,
                    table_name,
                    trigger_name,
                    function_schema,
                    function_name,
                    in_registry: false,
                    in_catalog: true,
                });
        }

        Ok(PgCaptureSetInspection {
            expected,
            missing_expected,
            conflicts,
            residual_managed: merged.into_values().collect(),
        })
    }

    fn verified_capture(
        &self,
        table: &PgCaptureTable,
        status: PgTriggerStatus,
    ) -> SyncResult<PgVerifiedCapture> {
        require_installed(status)?;
        Ok(PgVerifiedCapture {
            table: table.clone(),
            scope: self.scope.clone(),
            managed_schema: self.connector.pool().managed_schema().to_owned(),
            apply_role: self.apply_role.clone(),
        })
    }

    async fn lifecycle(
        &self,
        table: &PgCaptureTable,
        action: Lifecycle,
    ) -> SyncResult<PgTriggerStatus> {
        table.validate()?;
        let mut connection = self.connector.connect_install().await?;
        let timeout = connection.query_timeout();
        let tx = run_pg(
            timeout,
            "start capture maintenance",
            connection.transaction(),
        )
        .await?;
        let spec = CaptureSpec::load(
            &tx,
            timeout,
            self.connector.pool().managed_schema(),
            &self.scope,
            table,
            &self.apply_role,
            CaptureLock::Maintenance,
        )
        .await?;
        let state = spec.inspect(&tx, timeout).await?;
        if matches!(
            (&action, &state),
            (
                Lifecycle::Install,
                PgTriggerStatus::Absent | PgTriggerStatus::Installed
            ) | (Lifecycle::Verify, PgTriggerStatus::Installed)
        ) {
            spec.verify_existing_rows(&tx, timeout).await?;
        }
        let result = match (action, state) {
            (Lifecycle::Install, PgTriggerStatus::Absent) => {
                spec.install(&tx, timeout).await?;
                spec.inspect(&tx, timeout).await?
            }
            (Lifecycle::Uninstall, PgTriggerStatus::Installed) => {
                spec.uninstall(&tx, timeout).await?;
                PgTriggerStatus::Absent
            }
            (_, status) => status,
        };
        if matches!(action, Lifecycle::Install) {
            require_installed(result.clone())?;
            spec.verify_owner(&tx, timeout).await?;
        }
        run_pg(timeout, "commit capture maintenance", tx.commit()).await?;
        Ok(result)
    }
}

fn require_installed(status: PgTriggerStatus) -> SyncResult<()> {
    match status {
        PgTriggerStatus::Installed => Ok(()),
        PgTriggerStatus::Absent => Err(SyncError::SchemaMismatch(
            "PostgreSQL capture trigger is absent".into(),
        )),
        PgTriggerStatus::Conflict(reason) => Err(SyncError::SchemaMismatch(reason)),
    }
}

fn validate_capture_set_tables(tables: &[PgCaptureTable]) -> SyncResult<()> {
    let mut physical = BTreeSet::new();
    let mut mappings = BTreeSet::new();
    for table in tables {
        table.validate()?;
        if !physical.insert((table.schema.as_str(), table.table.as_str())) {
            return Err(SyncError::ConfigurationError(format!(
                "duplicate table {}.{} in capture set",
                table.schema, table.table
            )));
        }
        if !mappings.insert(table.mapping_name.as_str()) {
            return Err(SyncError::ConfigurationError(format!(
                "duplicate mapping_name {:?} in capture set",
                table.mapping_name
            )));
        }
    }
    Ok(())
}

fn ensure_capture_set_clean(inspection: &PgCaptureSetInspection) -> SyncResult<()> {
    if !inspection.residual_managed.is_empty() {
        let residual: Vec<String> = inspection
            .residual_managed
            .iter()
            .map(|r| format!("{}.{} ({})", r.table_schema, r.table_name, r.trigger_name))
            .collect();
        return Err(SyncError::SchemaMismatch(format!(
            "residual managed PostgreSQL capture trigger(s) found for unselected table(s): {}",
            residual.join(", ")
        )));
    }
    if !inspection.missing_expected.is_empty() {
        let missing: Vec<String> = inspection
            .missing_expected
            .iter()
            .map(|(s, t)| format!("{s}.{t}"))
            .collect();
        return Err(SyncError::SchemaMismatch(format!(
            "missing expected PostgreSQL capture trigger(s): {}",
            missing.join(", ")
        )));
    }
    if let Some(((s, t), reason)) = inspection.conflicts.iter().next() {
        return Err(SyncError::SchemaMismatch(format!(
            "capture trigger conflict on {s}.{t}: {reason}"
        )));
    }
    Ok(())
}

#[derive(Clone, Copy)]
enum Lifecycle {
    Inspect,
    Install,
    Verify,
    Uninstall,
}

enum CaptureLock {
    Read,
    Maintenance,
}

struct CaptureSpec<'a> {
    scope: &'a PgSourceScope,
    table: &'a PgCaptureTable,
    managed_schema: &'a str,
    relation: String,
    relation_oid: u32,
    relation_shape: String,
    apply_role: &'a str,
    apply_role_oid: u32,
    registry: String,
    function_name: String,
    function: String,
}

impl<'a> CaptureSpec<'a> {
    async fn verify_existing_rows(
        &self,
        tx: &Transaction<'_>,
        timeout: Duration,
    ) -> SyncResult<()> {
        let mut cases = String::new();
        for (index, column) in self.table.columns.iter().enumerate() {
            let value = quote_pg_identifier(&column.name)?;
            if let Some(invalid) = column.invalid_value(&value) {
                writeln!(cases, "WHEN {invalid} THEN {index}")
                    .expect("writing to a String cannot fail");
            }
        }
        if cases.is_empty() {
            return Ok(());
        }
        // The maintenance lock prevents concurrent writes and schema changes. Fail
        // closed if the installation login cannot see the complete table under RLS.
        run_pg(
            timeout,
            "require unfiltered visibility for PostgreSQL capture preflight",
            tx.batch_execute(
                "SET LOCAL row_security = off; SET LOCAL standard_conforming_strings = on",
            ),
        )
        .await?;
        let sql = format!(
            "SELECT invalid_column FROM (
                SELECT CASE {cases} END AS invalid_column FROM ONLY {}
             ) AS checked WHERE invalid_column IS NOT NULL LIMIT 1",
            self.relation
        );
        let invalid = run_pg(
            timeout,
            "scan existing PostgreSQL rows for values outside the MySQL 5.5 capture range",
            tx.query_opt(&sql, &[]),
        )
        .await?;
        if let Some(row) = invalid {
            let column = &self.table.columns[row.get::<_, i32>(0) as usize];
            return Err(SyncError::DataConversionError(format!(
                "existing PostgreSQL row on {} has a value outside the MySQL 5.5 capture range in column {:?}",
                self.relation, column.name,
            )));
        }
        Ok(())
    }

    async fn load(
        tx: &Transaction<'_>,
        timeout: Duration,
        managed_schema: &'a str,
        scope: &'a PgSourceScope,
        table: &'a PgCaptureTable,
        apply_role: &'a str,
        lock: CaptureLock,
    ) -> SyncResult<Self> {
        let relation = table.qualified_table()?;
        let registry = quote_qualified_pg_table(managed_schema, TRIGGER_REGISTRY_TABLE)?;
        let (registry_lock, relation_lock) = match lock {
            CaptureLock::Read => ("ACCESS SHARE", "ACCESS SHARE"),
            CaptureLock::Maintenance => ("SHARE ROW EXCLUSIVE", "ACCESS EXCLUSIVE"),
        };
        run_pg(
            timeout,
            "freeze writes and trigger DDL during capture maintenance",
            tx.batch_execute(&format!(
                "SET LOCAL search_path = pg_catalog, pg_temp;
                 LOCK TABLE ONLY {registry} IN {registry_lock} MODE;
                 LOCK TABLE ONLY {relation} IN {relation_lock} MODE"
            )),
        )
        .await?;
        let live = inspect_capture_relation(tx, timeout, table).await?;
        let role = run_pg(
            timeout,
            "verify capture writer role",
            tx.query_opt(
                "SELECT oid FROM pg_roles WHERE rolname = $1 AND rolcanlogin AND NOT rolsuper",
                &[&apply_role],
            ),
        )
        .await?
        .ok_or_else(|| {
            SyncError::ConfigurationError(
                "capture requires a dedicated non-superuser sync login".into(),
            )
        })?;
        let digest = Sha256::digest(format!("{}\0{}", table.schema, table.table));
        let suffix = digest[..16].iter().fold(String::new(), |mut output, byte| {
            write!(output, "{byte:02x}").expect("writing to a String cannot fail");
            output
        });
        let function_name = format!("bifrost_capture_{suffix}");
        let function = quote_qualified_pg_table(managed_schema, &function_name)?;
        Ok(Self {
            scope,
            table,
            managed_schema,
            relation,
            relation_oid: live.0,
            relation_shape: live.1,
            apply_role,
            apply_role_oid: role.get(0),
            registry,
            function_name,
            function,
        })
    }

    async fn inspect(
        &self,
        tx: &Transaction<'_>,
        timeout: Duration,
    ) -> SyncResult<PgTriggerStatus> {
        let records = run_pg(
            timeout,
            "inspect live trigger definitions",
            tx.query(
                "SELECT t.tgname, n.nspname, p.proname,
                    jsonb_build_array(t.oid, t.tgenabled, t.tgconstraint, t.tgtype,
                        pg_get_triggerdef(t.oid), p.oid, p.proowner, p.proacl,
                        p.proconfig, pg_get_functiondef(p.oid))::text
                 FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
                 JOIN pg_namespace n ON n.oid = p.pronamespace
                 WHERE t.tgrelid = $1 AND NOT t.tgisinternal
                   AND (t.tgname = $2 OR t.tgtype::int & 1 = 0
                        OR (t.tgtype::int & 3 = 1 AND t.tgtype::int & 28 <> 0))
                 ORDER BY t.tgname",
                &[&self.relation_oid, &TRIGGER_NAME],
            ),
        )
        .await?;
        let registry = run_pg(
            timeout,
            "read capture ownership registry",
            tx.query_opt(
                &format!(
                    "SELECT function_schema, function_name, fingerprint FROM {}
                     WHERE trigger_schema = $1 AND table_schema = $1 AND table_name = $2
                         AND trigger_name = $3",
                    self.registry
                ),
                &[&self.table.schema, &self.table.table, &TRIGGER_NAME],
            ),
        )
        .await?;
        match (records.as_slice(), registry) {
            ([], None) => {
                let function = run_pg(
                    timeout,
                    "check for unregistered capture function",
                    tx.query_one(
                        "SELECT to_regprocedure($1) IS NOT NULL",
                        &[&format!("{}()", self.function)],
                    ),
                )
                .await?;
                if function.get::<_, bool>(0) {
                    return Ok(PgTriggerStatus::Conflict(format!(
                        "unregistered function occupies {}",
                        self.function
                    )));
                }
                Ok(PgTriggerStatus::Absent)
            }
            ([record], Some(registry))
                if record.get::<_, &str>(0) == TRIGGER_NAME
                    && record.get::<_, &str>(1) == self.managed_schema
                    && record.get::<_, &str>(2) == self.function_name
                    && registry.get::<_, &str>(0) == self.managed_schema
                    && registry.get::<_, &str>(1) == self.function_name
                    && registry.get::<_, Vec<u8>>(2)
                        == self.fingerprint(record.get::<_, &str>(3))? =>
            {
                self.verify_owner(tx, timeout).await?;
                self.verify_layout(tx, timeout).await?;
                Ok(PgTriggerStatus::Installed)
            }
            (records, _) => Ok(PgTriggerStatus::Conflict(format!(
                "trigger ownership or capture definition drift on {}: {:?}",
                self.relation,
                records
                    .iter()
                    .map(|row| row.get::<_, &str>(3))
                    .collect::<Vec<_>>(),
            ))),
        }
    }

    fn fingerprint(&self, catalog: &str) -> SyncResult<[u8; 32]> {
        let mut digest = Sha256::new();
        digest.update(b"bifrost/pg-trigger/v1\0");
        let definition = self.body()?;
        for part in [catalog, self.relation_shape.as_str(), definition.as_str()] {
            digest.update((part.len() as u64).to_be_bytes());
            digest.update(part.as_bytes());
        }
        Ok(digest.finalize().into())
    }

    async fn verify_owner(&self, tx: &Transaction<'_>, timeout: Duration) -> SyncResult<()> {
        verify_outbox_owner(tx, timeout, self.managed_schema, self.scope).await
    }

    fn layout_digest(&self) -> SyncResult<[u8; 32]> {
        let columns = self
            .table
            .columns
            .iter()
            .map(|column| (&column.name, column.wire_type as u8))
            .collect::<Vec<_>>();
        let capture_mode_tag = match self.table.capture_mode {
            TableCaptureMode::OneWay => 0_u8,
            TableCaptureMode::Bidirectional => 1_u8,
        };
        let layout = serde_json::to_vec(&(
            &self.table.schema,
            &self.table.table,
            &self.table.primary_key,
            columns,
            self.table.fingerprint.0,
            self.table.external_threshold,
            capture_mode_tag,
        ))
        .map_err(|error| SyncError::SerializationError(error.into()))?;
        Ok(Sha256::digest(layout).into())
    }

    async fn verify_layout(&self, tx: &Transaction<'_>, timeout: Duration) -> SyncResult<()> {
        let layout = quote_qualified_pg_table(self.managed_schema, CAPTURE_LAYOUT_TABLE)?;
        let digest = self.layout_digest()?;
        let live = run_pg(timeout, "verify generation-bound PostgreSQL capture layout", tx.query_opt(
            &format!("SELECT 1 FROM {layout} WHERE source_generation = $1::text::numeric
                AND mapping_name = $2 AND table_schema = $3 AND table_name = $4 AND layout_digest = $5 FOR SHARE"),
            &[&self.scope.source_generation.to_string(), &self.table.mapping_name, &self.table.schema, &self.table.table, &&digest[..]],
        )).await?;
        if live.is_none() {
            return Err(SyncError::SchemaMismatch(
                "capture layout has changed within the active generation".into(),
            ));
        }
        Ok(())
    }

    async fn install(&self, tx: &Transaction<'_>, timeout: Duration) -> SyncResult<()> {
        let owner = quote_qualified_pg_table(self.managed_schema, OUTBOX_OWNER_TABLE)?;
        let state = quote_qualified_pg_table(self.managed_schema, ROW_STATE_TABLE)?;
        let layout = quote_qualified_pg_table(self.managed_schema, CAPTURE_LAYOUT_TABLE)?;
        let trigger = quote_pg_identifier(TRIGGER_NAME)?;
        let body = format!(
            "E'{}'",
            self.body()?.replace('\\', "\\\\").replace('\'', "''")
        );
        run_pg(
            timeout,
            "initialize capture ledger and ownership binding",
            tx.batch_execute(&format!(
                "CREATE TABLE IF NOT EXISTS {owner} (
                    id smallint PRIMARY KEY CHECK (id = 1),
                    pipeline_id text NOT NULL, source_node_id text NOT NULL,
                    peer_node_id text NOT NULL, source_generation numeric(20,0) NOT NULL
                 );
                 CREATE TABLE IF NOT EXISTS {state} (
                    pipeline_id text NOT NULL, table_name text NOT NULL, key_payload bytea NOT NULL,
                    source_generation numeric(20,0) NOT NULL, local_version bigint,
                    current_digest bytea, peer_baseline bytea NOT NULL, peer_row_payload bytea,
                    PRIMARY KEY (pipeline_id, table_name, key_payload),
                    CHECK (octet_length(peer_baseline) = 80),
                    CHECK (current_digest IS NULL OR octet_length(current_digest) = 32)
                 );
                 CREATE TABLE IF NOT EXISTS {layout} (
                    source_generation numeric(20,0) NOT NULL,
                    mapping_name text NOT NULL, table_schema text NOT NULL, table_name text NOT NULL,
                    layout_digest bytea NOT NULL CHECK (octet_length(layout_digest) = 32),
                    PRIMARY KEY (source_generation, mapping_name),
                    UNIQUE (source_generation, table_schema, table_name)
                 )"
            )),
        )
        .await?;
        let generation = self.scope.source_generation.to_string();
        run_pg(
            timeout,
            "bind managed outbox to one capture direction",
            tx.execute(
                &format!("INSERT INTO {owner} VALUES (1, $1, $2, $3, $4::text::numeric) ON CONFLICT (id) DO NOTHING"),
                &[&self.scope.pipeline_id, &self.scope.source_node_id, &self.scope.peer_node_id, &generation],
            ),
        )
        .await?;
        self.verify_owner(tx, timeout).await?;
        let digest = self.layout_digest()?;
        run_pg(timeout, "bind ordered PostgreSQL capture layout to the generation", tx.execute(
            &format!("INSERT INTO {layout} (source_generation, mapping_name, table_schema, table_name, layout_digest)
                VALUES ($1::text::numeric, $2, $3, $4, $5) ON CONFLICT DO NOTHING"),
            &[&generation, &self.table.mapping_name, &self.table.schema, &self.table.table, &&digest[..]],
        )).await?;
        self.verify_layout(tx, timeout).await?;
        run_pg(
            timeout,
            "create and enable PostgreSQL capture trigger",
            tx.batch_execute(&format!(
                "CREATE FUNCTION {}() RETURNS trigger LANGUAGE plpgsql SECURITY DEFINER
                    SET search_path = pg_catalog, pg_temp SET timezone = 'UTC'
                    SET DateStyle = 'ISO, YMD' SET extra_float_digits = 3 AS {body};
                 REVOKE ALL ON FUNCTION {}() FROM PUBLIC;
                 CREATE TRIGGER {trigger} AFTER INSERT OR UPDATE OR DELETE ON {}
                    FOR EACH ROW EXECUTE FUNCTION {}();
                 ALTER TABLE ONLY {} ENABLE ALWAYS TRIGGER {trigger}",
                self.function, self.function, self.relation, self.function, self.relation
            )),
        )
        .await?;
        let row = run_pg(
            timeout,
            "read generated capture trigger fingerprint",
            tx.query_one(
                "SELECT jsonb_build_array(t.oid, t.tgenabled, t.tgconstraint, t.tgtype,
                    pg_get_triggerdef(t.oid), p.oid, p.proowner, p.proacl,
                    p.proconfig, pg_get_functiondef(p.oid))::text
                 FROM pg_trigger t JOIN pg_proc p ON p.oid = t.tgfoid
                 WHERE t.tgrelid = $1 AND t.tgname = $2",
                &[&self.relation_oid, &TRIGGER_NAME],
            ),
        )
        .await?;
        let fingerprint = self.fingerprint(row.get(0))?;
        run_pg(
            timeout,
            "register actual PostgreSQL capture ownership",
            tx.execute(
                &format!("INSERT INTO {} (trigger_schema, table_schema, table_name, trigger_name,
                    function_schema, function_name, fingerprint) VALUES ($1, $1, $2, $3, $4, $5, $6)", self.registry),
                &[&self.table.schema, &self.table.table, &TRIGGER_NAME, &self.managed_schema,
                    &self.function_name, &&fingerprint[..]],
            ),
        )
        .await?;
        Ok(())
    }

    async fn uninstall(&self, tx: &Transaction<'_>, timeout: Duration) -> SyncResult<()> {
        let trigger = quote_pg_identifier(TRIGGER_NAME)?;
        run_pg(
            timeout,
            "remove verified trigger and function",
            tx.batch_execute(&format!(
                "DROP TRIGGER {trigger} ON {} RESTRICT; DROP FUNCTION {}() RESTRICT",
                self.relation, self.function,
            )),
        )
        .await?;
        run_pg(
            timeout,
            "remove verified trigger registration",
            tx.execute(
                &format!(
                    "DELETE FROM {} WHERE trigger_schema = $1 AND table_schema = $1
                    AND table_name = $2 AND trigger_name = $3",
                    self.registry
                ),
                &[&self.table.schema, &self.table.table, &TRIGGER_NAME],
            ),
        )
        .await?;
        Ok(())
    }

    fn body(&self) -> SyncResult<String> {
        self.scope.validate()?;
        let outbox = quote_qualified_pg_table(self.managed_schema, OUTBOX_TABLE)?;
        let meta = quote_qualified_pg_table(self.managed_schema, OUTBOX_META_TABLE)?;
        let state = quote_qualified_pg_table(self.managed_schema, ROW_STATE_TABLE)?;
        let owner = quote_qualified_pg_table(self.managed_schema, OUTBOX_OWNER_TABLE)?;
        let inbound = quote_qualified_pg_table(self.managed_schema, PIPELINE_STATE_TABLE)?;
        let local = text_literal(&self.scope.source_node_id);
        let peer = text_literal(&self.scope.peer_node_id);
        let pipeline = text_literal(&self.scope.pipeline_id);
        // Align OutboxEvent.table_name with RoutedTableSpec::physical_source_table (SPEC §9.7, §20 T-1/T-2),
        // while keeping mapping_name as the logical state key for sync_pg_row_state.
        let outbox_table_name = text_literal(&self.table.table);
        let table_name = text_literal(&self.table.mapping_name);
        let role = text_literal(self.apply_role);
        let role_oid = self.apply_role_oid;
        let relation_oid = self.relation_oid;
        let generation = self.scope.source_generation;

        match self.table.capture_mode {
            TableCaptureMode::OneWay => {
                let old_pk = encode_pk_only(self.table, "OLD", "before")?;
                let new_pk = encode_pk_only(self.table, "NEW", "after")?;
                Ok(format!(
                    r#"DECLARE
                        before_pk bytea; after_pk bytea;
                        encoded_value bytea;
                        active_generation numeric; captured_at timestamptz;
                        capture_origin text := {local};
                        should_capture boolean := true;
                        login_oid oid := to_regrole(quote_ident(session_user))::oid;
                        apply_login boolean := false;
                    BEGIN
                        IF TG_RELID <> {relation_oid}::oid OR TG_WHEN <> 'AFTER' OR TG_LEVEL <> 'ROW' THEN
                            RAISE EXCEPTION 'Bifrost trigger invoked outside its registered relation';
                        END IF;
                        SELECT m.source_generation INTO active_generation
                        FROM {meta} m JOIN {owner} o ON o.id = m.id
                        WHERE m.id = 1 AND m.source_generation = o.source_generation
                          AND m.pipeline_id = {pipeline} AND m.source_node_id = {local} AND m.target_node_id = {peer}
                          AND o.pipeline_id = {pipeline} AND o.source_node_id = {local} AND o.peer_node_id = {peer}
                        FOR SHARE OF m, o;
                        IF active_generation IS DISTINCT FROM {generation}::numeric THEN
                            RAISE EXCEPTION 'Bifrost capture generation changed';
                        END IF;
                        IF login_oid = {role_oid}::oid OR session_user::text COLLATE "C" = ({role}) COLLATE "C" THEN
                            apply_login := true;
                            IF login_oid IS DISTINCT FROM {role_oid}::oid
                               OR session_user::text COLLATE "C" IS DISTINCT FROM ({role}) COLLATE "C"
                               OR current_setting('bifrost.origin_node_id', true) COLLATE "C"
                                  IS DISTINCT FROM ({peer}) COLLATE "C"
                               OR current_setting('bifrost.apply_txid', true)
                                  IS DISTINCT FROM pg_current_xact_id_if_assigned()::text
                               OR pg_current_xact_id_if_assigned() IS NULL OR pg_trigger_depth() <> 1
                               OR current_setting('bifrost.apply_relation_oid', true) IS DISTINCT FROM TG_RELID::text
                               OR current_setting('bifrost.apply_op', true) IS DISTINCT FROM TG_OP THEN
                                RAISE EXCEPTION 'Bifrost sync login lacks valid transaction origin';
                            END IF;
                            PERFORM 1 FROM {inbound} f
                            WHERE f.pipeline_id = {pipeline} AND f.source_node_id = {peer}
                              AND f.target_node_id = {local} AND f.source_generation > 0
                              AND f.source_generation::text = current_setting('bifrost.apply_generation', true)
                              AND f.lease_epoch > 0 AND f.lease_epoch::text = current_setting('bifrost.apply_epoch', true)
                              AND f.holder_id <> '' AND f.holder_id = current_setting('bifrost.apply_holder_id', true)
                            FOR SHARE;
                            IF NOT FOUND THEN
                                RAISE EXCEPTION 'Bifrost sync login lacks the current incoming fence';
                            END IF;
                            IF EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = TG_RELID
                                       AND NOT t.tgisinternal AND t.tgtype::int & 1 = 0) THEN
                                RAISE EXCEPTION 'Bifrost inbound apply found an unmanaged statement trigger';
                            END IF;
                            capture_origin := {peer};
                            should_capture := current_setting('bifrost.applying', true) IS DISTINCT FROM 'on';
                        END IF;
                        IF TG_OP <> 'INSERT' THEN {old_pk} END IF;
                        IF TG_OP <> 'DELETE' THEN {new_pk} END IF;

                        IF apply_login AND (
                            current_setting('bifrost.apply_old_pk', true) IS DISTINCT FROM coalesce(encode(before_pk, 'hex'), '')
                            OR current_setting('bifrost.apply_new_pk', true) IS DISTINCT FROM coalesce(encode(after_pk, 'hex'), '')
                        ) THEN
                            RAISE EXCEPTION 'Bifrost sync login statement keys do not match the authorised event';
                        END IF;

                        IF NOT should_capture THEN
                            RETURN NULL;
                        END IF;

                        captured_at := clock_timestamp();
                        INSERT INTO {outbox} (table_name, op_type, origin_node_id, peer_node_id,
                            capture_generation, old_pk_payload, new_pk_payload, created_at, next_attempt_at)
                        VALUES ({outbox_table_name}, left(TG_OP, 1), capture_origin, {peer}, active_generation,
                            before_pk, after_pk, captured_at, captured_at);
                        RETURN NULL;
                    END"#
                ))
            }
            TableCaptureMode::Bidirectional => {
                let old = encode_row(self.table, "OLD", "before")?;
                let new = encode_row(self.table, "NEW", "after")?;
                let fingerprint = byte_literal(&self.table.fingerprint.0);
                let absent = byte_literal(&PeerImageEvidence::absent_digest());
                Ok(format!(
                    r#"DECLARE
                        before_pk bytea; after_pk bytea; before_row bytea; after_row bytea;
                        before_base bigint; after_base bigint;
                        before_peer bytea; after_peer bytea;
                        before_peer_row bytea; after_peer_row bytea;
                        encoded_value bytea; row_piece bytea; key_bytes bytea;
                        previous_version bigint; snapshot_baseline bytea; snapshot_row bytea;
                        event_id bigint; active_generation numeric; captured_at timestamptz;
                        capture_origin text := {local};
                        should_capture boolean := true;
                        login_oid oid := to_regrole(quote_ident(session_user))::oid;
                        apply_login boolean := false;
                    BEGIN
                        IF TG_RELID <> {relation_oid}::oid OR TG_WHEN <> 'AFTER' OR TG_LEVEL <> 'ROW' THEN
                            RAISE EXCEPTION 'Bifrost trigger invoked outside its registered relation';
                        END IF;
                        SELECT m.source_generation INTO active_generation
                        FROM {meta} m JOIN {owner} o ON o.id = m.id
                        WHERE m.id = 1 AND m.source_generation = o.source_generation
                          AND m.pipeline_id = {pipeline} AND m.source_node_id = {local} AND m.target_node_id = {peer}
                          AND o.pipeline_id = {pipeline} AND o.source_node_id = {local} AND o.peer_node_id = {peer}
                        FOR SHARE OF m, o;
                        IF active_generation IS DISTINCT FROM {generation}::numeric THEN
                            RAISE EXCEPTION 'Bifrost capture generation changed';
                        END IF;
                        IF login_oid = {role_oid}::oid OR session_user::text COLLATE "C" = ({role}) COLLATE "C" THEN
                            apply_login := true;
                            IF login_oid IS DISTINCT FROM {role_oid}::oid
                               OR session_user::text COLLATE "C" IS DISTINCT FROM ({role}) COLLATE "C"
                               OR current_setting('bifrost.origin_node_id', true) COLLATE "C"
                                  IS DISTINCT FROM ({peer}) COLLATE "C"
                               OR current_setting('bifrost.apply_txid', true)
                                  IS DISTINCT FROM pg_current_xact_id_if_assigned()::text
                               OR pg_current_xact_id_if_assigned() IS NULL OR pg_trigger_depth() <> 1
                               OR current_setting('bifrost.apply_relation_oid', true) IS DISTINCT FROM TG_RELID::text
                               OR current_setting('bifrost.apply_op', true) IS DISTINCT FROM TG_OP THEN
                                RAISE EXCEPTION 'Bifrost sync login lacks valid transaction origin';
                            END IF;
                            PERFORM 1 FROM {inbound} f
                            WHERE f.pipeline_id = {pipeline} AND f.source_node_id = {peer}
                              AND f.target_node_id = {local} AND f.source_generation > 0
                              AND f.source_generation::text = current_setting('bifrost.apply_generation', true)
                              AND f.lease_epoch > 0 AND f.lease_epoch::text = current_setting('bifrost.apply_epoch', true)
                              AND f.holder_id <> '' AND f.holder_id = current_setting('bifrost.apply_holder_id', true)
                            FOR SHARE;
                            IF NOT FOUND THEN
                                RAISE EXCEPTION 'Bifrost sync login lacks the current incoming fence';
                            END IF;
                            IF EXISTS (SELECT 1 FROM pg_trigger t WHERE t.tgrelid = TG_RELID
                                       AND NOT t.tgisinternal AND t.tgtype::int & 1 = 0) THEN
                                RAISE EXCEPTION 'Bifrost inbound apply found an unmanaged statement trigger';
                            END IF;
                            capture_origin := {peer};
                            should_capture := current_setting('bifrost.applying', true) IS DISTINCT FROM 'on';
                        END IF;
                        IF TG_OP <> 'INSERT' THEN {old} END IF;
                        IF TG_OP <> 'DELETE' THEN {new} END IF;

                        IF apply_login AND (
                            current_setting('bifrost.apply_old_pk', true) IS DISTINCT FROM coalesce(encode(before_pk, 'hex'), '')
                            OR current_setting('bifrost.apply_new_pk', true) IS DISTINCT FROM coalesce(encode(after_pk, 'hex'), '')
                        ) THEN
                            RAISE EXCEPTION 'Bifrost sync login statement keys do not match the authorised event';
                        END IF;

                        IF NOT should_capture THEN
                            -- A local version refers to the original local image. An inbound
                            -- write can invalidate that image even when a large column is unchanged.
                            UPDATE {state} s SET current_digest = NULL
                            WHERE s.pipeline_id = {pipeline} AND s.table_name = {table_name}
                              AND s.source_generation = active_generation AND s.key_payload IN (before_pk, after_pk);
                            RETURN NULL;
                        END IF;

                        FOR key_bytes IN SELECT DISTINCT k FROM unnest(ARRAY[before_pk, after_pk]) AS keys(k)
                            WHERE k IS NOT NULL ORDER BY k
                        LOOP
                            -- SPEC §20 N-4 (D-5): Frozen V1 80-byte peer_baseline layout:
                            -- peer_generation(8B BE) || peer_version(8B BE) || mapping_fingerprint(32B) || peer_image_digest(32B).
                            -- Peer identity is bound by the single outbound link scope; V2 migrates via generation switch.
                            INSERT INTO {state} (pipeline_id, table_name, key_payload, source_generation, peer_baseline)
                            VALUES ({pipeline}, {table_name}, key_bytes, active_generation,
                                    int8send(0) || int8send(0) || {fingerprint} || {absent})
                            ON CONFLICT (pipeline_id, table_name, key_payload) DO NOTHING;
                            SELECT s.local_version, s.peer_baseline, s.peer_row_payload
                            INTO STRICT previous_version, snapshot_baseline, snapshot_row
                            FROM {state} s
                            WHERE s.pipeline_id = {pipeline} AND s.table_name = {table_name}
                              AND s.key_payload = key_bytes AND s.source_generation = active_generation
                            FOR UPDATE;
                            IF key_bytes = before_pk THEN
                                before_base := previous_version;
                                before_peer := snapshot_baseline;
                                before_peer_row := snapshot_row;
                            END IF;
                            IF key_bytes = after_pk THEN
                                after_base := previous_version;
                                after_peer := snapshot_baseline;
                                after_peer_row := snapshot_row;
                            END IF;
                        END LOOP;
                        captured_at := clock_timestamp();
                        INSERT INTO {outbox} (table_name, op_type, origin_node_id, peer_node_id,
                            capture_generation, old_pk_payload, new_pk_payload, old_row_payload, new_row_payload,
                            old_base_version, new_base_version, old_peer_baseline, new_peer_baseline,
                            old_peer_row_payload, new_peer_row_payload, created_at, next_attempt_at)
                        VALUES ({outbox_table_name}, left(TG_OP, 1), capture_origin, {peer}, active_generation,
                            before_pk, after_pk, before_row, after_row, before_base, after_base,
                            before_peer, after_peer, before_peer_row, after_peer_row, captured_at, captured_at)
                        RETURNING id INTO event_id;
                        UPDATE {state} s SET local_version = event_id,
                            current_digest = CASE WHEN s.key_payload = after_pk THEN sha256(after_row) END
                        WHERE s.pipeline_id = {pipeline} AND s.table_name = {table_name}
                            AND s.key_payload IN (before_pk, after_pk);
                        RETURN NULL;
                    END"#
                ))
            }
        }
    }
}

pub(crate) async fn verify_outbox_owner(
    tx: &Transaction<'_>,
    timeout: Duration,
    schema: &str,
    scope: &PgSourceScope,
) -> SyncResult<()> {
    scope.validate()?;
    let owner = quote_qualified_pg_table(schema, OUTBOX_OWNER_TABLE)?;
    let meta = quote_qualified_pg_table(schema, OUTBOX_META_TABLE)?;
    let row = run_pg(
        timeout,
        "lock and validate PostgreSQL outbox identity",
        tx.query_opt(
            &format!(
                "SELECT m.pipeline_id, m.source_node_id, m.target_node_id
                 FROM {owner} o JOIN {meta} m ON m.id = o.id
                 WHERE o.id = 1 AND o.pipeline_id = $1 AND o.source_node_id = $2
                   AND o.peer_node_id = $3 AND o.source_generation = $4::text::numeric
                   AND o.source_generation = m.source_generation FOR SHARE OF o, m"
            ),
            &[
                &scope.pipeline_id,
                &scope.source_node_id,
                &scope.peer_node_id,
                &scope.source_generation.to_string(),
            ],
        ),
    )
    .await?;
    let Some(row) = row else {
        return Err(SyncError::LeaseLost(
            "PostgreSQL outbox owner or generation does not match this direction".into(),
        ));
    };
    let meta_pipeline: &str = row.get(0);
    let meta_source: &str = row.get(1);
    let meta_target: &str = row.get(2);
    validate_scope_id_lease(meta_pipeline, "sync_outbox_meta.pipeline_id")?;
    validate_node_id_lease(meta_source, "sync_outbox_meta.source_node_id")?;
    validate_node_id_lease(meta_target, "sync_outbox_meta.target_node_id")?;
    if meta_pipeline != scope.pipeline_id
        || meta_source != scope.source_node_id
        || meta_target != scope.peer_node_id
    {
        return Err(SyncError::LeaseLost(format!(
            "PostgreSQL sync_outbox_meta link binding ({meta_pipeline:?}, {meta_source:?} -> {meta_target:?}) does not match active scope ({:?}, {:?} -> {:?})",
            scope.pipeline_id, scope.source_node_id, scope.peer_node_id
        )));
    }
    Ok(())
}

async fn inspect_capture_relation(
    tx: &Transaction<'_>,
    timeout: Duration,
    table: &PgCaptureTable,
) -> SyncResult<(u32, String)> {
    let relation = run_pg(
        timeout,
        "verify local capture table and primary key",
        tx.query_opt(
            "SELECT c.oid, ARRAY(
                SELECT a.attname::text FROM pg_constraint con
                CROSS JOIN LATERAL unnest(con.conkey) WITH ORDINALITY AS k(attnum, ord)
                JOIN pg_attribute a ON a.attrelid = con.conrelid AND a.attnum = k.attnum
                WHERE con.conrelid = c.oid AND con.contype = 'p' AND NOT con.condeferrable
                ORDER BY k.ord)
             FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace
             WHERE n.nspname = $1 AND c.relname = $2 AND c.relkind = 'r'
                 AND c.relpersistence = 'p' AND NOT c.relispartition
                 AND NOT EXISTS (SELECT 1 FROM pg_inherits i WHERE c.oid IN (i.inhparent, i.inhrelid))
                 AND NOT EXISTS (SELECT 1 FROM pg_constraint f WHERE f.contype = 'f'
                     AND c.oid IN (f.conrelid, f.confrelid)
                     AND (f.confdeltype IN ('c', 'n', 'd') OR f.confupdtype IN ('c', 'n', 'd')))",
            &[&table.schema, &table.table],
        ),
    )
    .await?
    .ok_or_else(|| SyncError::SchemaMismatch(format!(
        "capture requires a permanent PostgreSQL table without inheritance or cascading foreign keys: {}.{}",
        table.schema, table.table
    )))?;
    let oid = relation.get(0);
    if relation.get::<_, Vec<String>>(1) != table.primary_key {
        return Err(SyncError::SchemaMismatch(
            "capture primary key differs from live PostgreSQL primary key".into(),
        ));
    }
    let rows = run_pg(
        timeout,
        "verify mapped PostgreSQL column types",
        tx.query(
            "SELECT a.attname, t.typname, n.nspname,
                 jsonb_build_array(a.attname, a.attnum, a.atttypid, a.atttypmod, a.attcollation,
                     a.attnotnull, a.attgenerated, a.attidentity,
                     col.collisdeterministic, col.collversion)::text,
                 information_schema._pg_numeric_precision(a.atttypid, a.atttypmod)::int,
                 CASE WHEN t.typname = 'numeric' AND a.atttypmod >= 4 THEN
                    (((a.atttypmod - 4) & 2047) # 1024) - 1024
                 END, a.atttypmod, a.attnum, quote_ident(a.attname)
             FROM pg_attribute a JOIN pg_type t ON t.oid = a.atttypid
             JOIN pg_namespace n ON n.oid = t.typnamespace
             LEFT JOIN pg_collation col ON col.oid = a.attcollation
             WHERE a.attrelid = $1 AND a.attnum > 0 AND NOT a.attisdropped ORDER BY a.attnum",
            &[&oid],
        ),
    )
    .await?;
    for column in &table.columns {
        let Some(row) = rows.iter().find(|row| {
            row.get::<_, &str>(0) == column.name
                && row.get::<_, &str>(2) == "pg_catalog"
                && column.accepts_pg_type(row.get(1), row.get(4), row.get(5))
        }) else {
            return Err(SyncError::SchemaMismatch(format!(
                "live PostgreSQL column {} does not match its capture wire type",
                column.name
            )));
        };
        if matches!(
            column.wire_type,
            RowTypeTag::DateTime | RowTypeTag::Timestamp
        ) && row.get::<_, i32>(6) != 0
            && !has_whole_second_check(tx, timeout, oid, row.get(7), row.get(8), column.wire_type)
                .await?
        {
            return Err(SyncError::SchemaMismatch(format!(
                "PostgreSQL capture column {}.{}.{} requires declared whole-second precision or an enforced and validated whole-second CHECK",
                table.schema, table.table, column.name,
            )));
        }
    }
    let shape = rows
        .into_iter()
        .map(|row| row.get::<_, String>(3))
        .collect::<Vec<_>>()
        .join("\n");
    Ok((oid, shape))
}

async fn has_whole_second_check(
    tx: &Transaction<'_>,
    timeout: Duration,
    relation_oid: u32,
    attnum: i16,
    column: &str,
    wire_type: RowTypeTag,
) -> SyncResult<bool> {
    let (cast, utc_trunc) = match wire_type {
        RowTypeTag::DateTime => (format!("{column}::timestamp(0) without time zone"), None),
        RowTypeTag::Timestamp => (
            format!("{column}::timestamp(0) with time zone"),
            Some(format!("date_trunc('second'::text, {column}, 'UTC'::text)")),
        ),
        _ => return Ok(false),
    };
    // Match complete, canonical catalog expressions under the pinned pg_catalog
    // search_path. Checking fragments would allow weaker predicates and wrong columns.
    let trunc = format!("date_trunc('second'::text, {column})");
    let predicates = [Some(cast), Some(trunc), utc_trunc]
        .into_iter()
        .flatten()
        .flat_map(|expr| [format!("{column} = {expr}"), format!("{expr} = {column}")])
        .flat_map(|expr| [format!("{column} IS NULL OR {expr}"), expr])
        .collect::<Vec<_>>();
    let verified = run_pg(
        timeout,
        "verify PostgreSQL whole-second CHECK constraint",
        tx.query_one(
            "SELECT EXISTS (
                SELECT 1 FROM pg_constraint
                WHERE conrelid = $1 AND contype = 'c' AND convalidated AND conenforced
                  AND conkey = ARRAY[$2]::smallint[]
                  AND pg_get_expr(conbin, conrelid, true) COLLATE \"C\" = ANY($3)
             )",
            &[&relation_oid, &attnum, &predicates],
        ),
    )
    .await?;
    Ok(verified.get(0))
}

fn encode_pk_only(table: &PgCaptureTable, record: &str, variable: &str) -> SyncResult<String> {
    let key_header = byte_literal(&[PK_PAYLOAD_VERSION, table.primary_key.len() as u8]);
    let mut sql = format!("{variable}_pk := {key_header};\n");
    let max_pk_bytes = MAX_PK_CONTENT_BYTES + 2 + table.primary_key.len() * 5;
    for column in table.key_columns()? {
        let value = format!("{record}.{}", quote_pg_identifier(&column.name)?);
        let raw = column.canonical_bytes(&value);
        let tag = byte_literal(&[column.wire_type as u8]);
        if let Some(invalid) = column.invalid_value(&value) {
            writeln!(
                sql,
                "IF {invalid} THEN RAISE EXCEPTION 'primary key cannot be represented in Bifrost PkPayload v1'; END IF;"
            )
            .expect("writing to a String cannot fail");
        }
        writeln!(
            sql,
            "encoded_value := {raw};
             IF encoded_value IS NULL OR octet_length({variable}_pk) + octet_length(encoded_value) + 5 > {max_pk_bytes} THEN
                 RAISE EXCEPTION 'invalid Bifrost primary key byte length';
             END IF;
             {variable}_pk := {variable}_pk || {tag} || int4send(octet_length(encoded_value)) || encoded_value;"
        )
        .expect("writing to a String cannot fail");
    }
    Ok(sql)
}

fn encode_row(table: &PgCaptureTable, record: &str, variable: &str) -> SyncResult<String> {
    let mut row_header = vec![ROW_PAYLOAD_VERSION];
    row_header.extend_from_slice(&(table.columns.len() as u16).to_be_bytes());
    row_header.extend_from_slice(&table.fingerprint.0);
    let key_header = byte_literal(&[PK_PAYLOAD_VERSION, table.primary_key.len() as u8]);
    let mut sql = format!("{variable}_pk := {key_header};\n");
    let max_pk_bytes = MAX_PK_CONTENT_BYTES + 2 + table.primary_key.len() * 5;
    for column in table.key_columns()? {
        let value = format!("{record}.{}", quote_pg_identifier(&column.name)?);
        let raw = column.canonical_bytes(&value);
        let tag = byte_literal(&[column.wire_type as u8]);
        writeln!(sql,
            "encoded_value := {raw};
             IF encoded_value IS NULL OR octet_length({variable}_pk) + octet_length(encoded_value) + 5 > {max_pk_bytes} THEN
                 RAISE EXCEPTION 'invalid Bifrost primary key byte length';
             END IF;
             {variable}_pk := {variable}_pk || {tag} || int4send(octet_length(encoded_value)) || encoded_value;"
        ).expect("writing to a String cannot fail");
    }
    let header = byte_literal(&row_header);
    writeln!(sql, "{variable}_row := {header};").expect("writing to a String cannot fail");
    for column in &table.columns {
        let value = format!("{record}.{}", quote_pg_identifier(&column.name)?);
        let tag = column.wire_type as u8;
        let null = byte_literal(&[tag, 0, 0, 0, 0, 0]);
        let inline = byte_literal(&[tag, 1]);
        let raw = column.canonical_bytes(&value);
        if let Some(invalid) = column.invalid_value(&value) {
            writeln!(sql,
                "IF {invalid} THEN RAISE EXCEPTION 'value cannot be represented in Bifrost RowPayload v1'; END IF;"
            ).expect("writing to a String cannot fail");
        }
        let external = if matches!(column.wire_type, RowTypeTag::Bytes | RowTypeTag::Text) {
            let header = byte_literal(&[tag, 2, 0, 0, 0, EXTERNAL_DIGEST_BYTES as u8]);
            let threshold = table.external_threshold;
            format!("ELSIF octet_length(encoded_value) > {threshold} THEN
                    row_piece := {header} || int8send(octet_length(encoded_value)::bigint) || sha256(encoded_value);")
        } else {
            String::new()
        };
        writeln!(
            sql,
            "encoded_value := {raw};
             IF encoded_value IS NULL THEN row_piece := {null};
             {external}
             ELSE
                 IF octet_length(encoded_value) > {MAX_INLINE_ROW} - 6 THEN
                     RAISE EXCEPTION 'Bifrost inline column exceeds capture limit';
                 END IF;
                 row_piece := {inline} || int4send(octet_length(encoded_value)) || encoded_value;
             END IF;
             IF octet_length({variable}_row) + octet_length(row_piece) > {MAX_INLINE_ROW} THEN
                 RAISE EXCEPTION 'Bifrost row image exceeds capture limit';
             END IF;
             {variable}_row := {variable}_row || row_piece;"
        )
        .expect("writing to a String cannot fail");
    }
    Ok(sql)
}
