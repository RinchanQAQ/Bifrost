//! Directed-link table routing, lifecycle gating, and mixed-batch partitioning
//! (`SPEC.md` §§2.3, 2.4, 3.3, 3.5, 9.7, 12.1; `PLAN.md` §3.6.3).

use std::collections::{BTreeMap, BTreeSet};

use crate::core::errors::{SyncError, SyncResult};
use crate::core::models::{OutboxEvent, TableCaptureMode, TableRegistrationPhase, TableSyncShape};

const MAX_IDENTIFIER_BYTES: usize = 128;

fn validate_identifier(kind: &str, value: &str) -> SyncResult<()> {
    if value.is_empty()
        || value.trim() != value
        || value.len() > MAX_IDENTIFIER_BYTES
        || value.contains('\0')
    {
        return Err(SyncError::ConfigurationError(format!(
            "{kind} must be a non-empty trimmed UTF-8 identifier <= {MAX_IDENTIFIER_BYTES} bytes without NUL"
        )));
    }
    Ok(())
}

/// Directed link identity (`pipeline_id`, `link_id`, `source_node_id`, `target_node_id`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct LinkScope {
    pub pipeline_id: String,
    pub link_id: String,
    pub source_node_id: String,
    pub target_node_id: String,
}

impl LinkScope {
    pub fn validate(&self) -> SyncResult<()> {
        validate_identifier("pipeline_id", &self.pipeline_id)?;
        validate_identifier("link_id", &self.link_id)?;
        validate_identifier("source_node_id", &self.source_node_id)?;
        validate_identifier("target_node_id", &self.target_node_id)?;
        if self.source_node_id == self.target_node_id {
            return Err(SyncError::ConfigurationError(format!(
                "link '{}' cannot connect node '{}' to itself",
                self.link_id, self.source_node_id
            )));
        }
        Ok(())
    }
}

/// Effective routing metadata for one logical table on a directed link.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct RoutedTableSpec {
    pub logical_table: String,
    pub physical_source_table: String,
    pub sync_shape: TableSyncShape,
}

/// Differences between configured effective tables and persisted `sync_bootstrap_state` rows.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RegistrationDrift {
    pub pending_add: BTreeSet<String>,
    pub pending_remove: BTreeSet<String>,
}

impl RegistrationDrift {
    pub fn is_empty(&self) -> bool {
        self.pending_add.is_empty() && self.pending_remove.is_empty()
    }
}

/// Per-event routing decision produced by [`LinkRouter::route_event`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum EventRouteDecision {
    Bidirectional {
        logical_table: String,
    },
    OneWay {
        logical_table: String,
        source_node_id: String,
        target_node_id: String,
    },
    DeferPendingAdd {
        logical_table: String,
        phase: TableRegistrationPhase,
    },
}

/// Outbox batch partitioned by table synchronization shape (SPEC §3.5, §20 T-2).
#[derive(Debug, Clone, Default, PartialEq)]
pub struct MixedBatchPartition {
    pub bidirectional: Vec<OutboxEvent>,
    pub one_way: Vec<OutboxEvent>,
}

impl MixedBatchPartition {
    pub fn is_empty(&self) -> bool {
        self.bidirectional.is_empty() && self.one_way.is_empty()
    }

    pub fn total_events(&self) -> usize {
        self.bidirectional.len() + self.one_way.len()
    }
}

/// Routes outbox events and derives capture/poll sets for one directed link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct LinkRouter {
    scope: LinkScope,
    effective_tables: BTreeMap<String, RoutedTableSpec>,
    physical_to_logical: BTreeMap<String, String>,
    registrations: BTreeMap<String, TableRegistrationPhase>,
}

impl LinkRouter {
    /// Builds a [`LinkRouter`] from a validated link scope, effective table specs keyed by
    /// `logical_table`, and persisted registration phases keyed by `logical_table`.
    pub fn new(
        scope: LinkScope,
        effective_tables: BTreeMap<String, RoutedTableSpec>,
        registrations: BTreeMap<String, TableRegistrationPhase>,
    ) -> SyncResult<Self> {
        scope.validate()?;

        let mut physical_to_logical = BTreeMap::new();
        for (logical_key, spec) in &effective_tables {
            if logical_key != &spec.logical_table {
                return Err(SyncError::ConfigurationError(format!(
                    "effective table key '{}' does not match spec.logical_table '{}'",
                    logical_key, spec.logical_table
                )));
            }
            validate_identifier("logical_table", &spec.logical_table)?;
            validate_identifier("physical_source_table", &spec.physical_source_table)?;

            match &spec.sync_shape {
                TableSyncShape::Bidirectional => {}
                TableSyncShape::OneWay {
                    source_node_id,
                    target_node_id,
                } => {
                    if source_node_id != &scope.source_node_id
                        || target_node_id != &scope.target_node_id
                    {
                        return Err(SyncError::ConfigurationError(format!(
                            "one-way table '{}' direction ({} -> {}) does not match link '{}' ({} -> {})",
                            spec.logical_table,
                            source_node_id,
                            target_node_id,
                            scope.link_id,
                            scope.source_node_id,
                            scope.target_node_id
                        )));
                    }
                }
                TableSyncShape::Disabled => {
                    return Err(SyncError::ConfigurationError(format!(
                        "disabled table '{}' cannot appear in link '{}' effective set",
                        spec.logical_table, scope.link_id
                    )));
                }
            }

            if let Some(existing) = physical_to_logical.insert(
                spec.physical_source_table.clone(),
                spec.logical_table.clone(),
            ) {
                return Err(SyncError::ConfigurationError(format!(
                    "physical source table '{}' on link '{}' maps to multiple logical tables ('{}', '{}')",
                    spec.physical_source_table, scope.link_id, existing, spec.logical_table
                )));
            }
        }

        for table_name in registrations.keys() {
            validate_identifier("registered_table", table_name)?;
        }

        Ok(Self {
            scope,
            effective_tables,
            physical_to_logical,
            registrations,
        })
    }

    pub fn scope(&self) -> &LinkScope {
        &self.scope
    }

    pub fn effective_tables(&self) -> &BTreeMap<String, RoutedTableSpec> {
        &self.effective_tables
    }

    pub fn registrations(&self) -> &BTreeMap<String, TableRegistrationPhase> {
        &self.registrations
    }

    pub fn spec_for_logical_table(&self, logical_table: &str) -> Option<&RoutedTableSpec> {
        self.effective_tables.get(logical_table)
    }

    pub fn spec_for_physical_table(&self, physical_source_table: &str) -> Option<&RoutedTableSpec> {
        self.physical_to_logical
            .get(physical_source_table)
            .and_then(|logical| self.effective_tables.get(logical))
    }

    /// Physical source table names in the effective set whose persisted registration phase
    /// [`TableRegistrationPhase::is_consumable`] (SPEC §3.3, §9.7).
    ///
    /// Intended for direct use as `allowed_tables` in `SourceReader::poll_pending_filtered`,
    /// matching `sync_outbox.table_name`. Skips missing registrations, `PendingAdd`, `Preflight`,
    /// `InstallCapture`, `SnapshotLoading`, `Removed`, and `Failed`.
    pub fn consumable_tables(&self) -> BTreeSet<String> {
        self.effective_tables
            .iter()
            .filter_map(|(logical, spec)| {
                let phase = self.registrations.get(logical)?;
                phase
                    .is_consumable()
                    .then(|| spec.physical_source_table.clone())
            })
            .collect()
    }

    /// Logical table names in the effective set whose persisted registration phase is consumable.
    pub fn consumable_logical_tables(&self) -> BTreeSet<String> {
        self.effective_tables
            .keys()
            .filter(|logical| {
                self.registrations
                    .get(*logical)
                    .is_some_and(|phase| phase.is_consumable())
            })
            .cloned()
            .collect()
    }

    /// Logical table names in the effective set currently in pre-snapshot-complete add phases
    /// (`PendingAdd`, `Preflight`, `InstallCapture`, `SnapshotLoading`).
    pub fn deferred_tables(&self) -> BTreeSet<String> {
        self.effective_tables
            .keys()
            .filter(|logical| {
                self.registrations
                    .get(*logical)
                    .is_some_and(|phase| phase.is_deferred_add())
            })
            .cloned()
            .collect()
    }

    /// Physical source tables requiring capture on `scope.source_node_id`, paired with their
    /// required [`TableCaptureMode`] (SPEC §2.4 #6, §7.3, §8.5).
    pub fn expected_capture_tables(&self) -> BTreeMap<String, TableCaptureMode> {
        self.effective_tables
            .values()
            .map(|spec| {
                let mode = match &spec.sync_shape {
                    TableSyncShape::Bidirectional => TableCaptureMode::Bidirectional,
                    TableSyncShape::OneWay { .. } => TableCaptureMode::OneWay,
                    TableSyncShape::Disabled => unreachable!("validated in LinkRouter::new"),
                };
                (spec.physical_source_table.clone(), mode)
            })
            .collect()
    }

    /// Computes structured drift between `effective_tables` and `registrations` (SPEC §2.4 #8, §12.1 #5).
    ///
    /// - `pending_add`: effective tables absent from `registrations` or marked `Removed`.
    /// - `pending_remove`: non-`Removed` persisted registrations absent from `effective_tables`.
    pub fn registration_drift(&self) -> RegistrationDrift {
        let pending_add = self
            .effective_tables
            .keys()
            .filter(|logical| {
                matches!(
                    self.registrations.get(*logical),
                    None | Some(TableRegistrationPhase::Removed)
                )
            })
            .cloned()
            .collect();

        let pending_remove = self
            .registrations
            .iter()
            .filter(|(logical, phase)| {
                **phase != TableRegistrationPhase::Removed
                    && !self.effective_tables.contains_key(*logical)
            })
            .map(|(logical, _)| logical.clone())
            .collect();

        RegistrationDrift {
            pending_add,
            pending_remove,
        }
    }

    /// Rejects startup when configured effective tables diverge from persisted registrations
    /// (SPEC §2.4 #8, §12.1 #5).
    pub fn check_registration_consistency(&self) -> SyncResult<()> {
        let drift = self.registration_drift();
        if !drift.is_empty() {
            return Err(SyncError::ConfigurationError(format!(
                "link '{}' registration drift (pending_add={:?}, pending_remove={:?})",
                self.scope.link_id, drift.pending_add, drift.pending_remove
            )));
        }
        Ok(())
    }

    /// Routes a single outbox event based on effective link routing and persisted registration phase.
    pub fn route_event(&self, event: &OutboxEvent) -> SyncResult<EventRouteDecision> {
        let Some(spec) = self.spec_for_physical_table(&event.table_name) else {
            return Err(SyncError::TableNotRouted(format!(
                "event {} for source table '{}' is not routed on link '{}' ({} -> {})",
                event.event_id,
                event.table_name,
                self.scope.link_id,
                self.scope.source_node_id,
                self.scope.target_node_id
            )));
        };

        let phase = self.registrations.get(&spec.logical_table).copied();
        match phase {
            Some(p) if p.is_deferred_add() => Ok(EventRouteDecision::DeferPendingAdd {
                logical_table: spec.logical_table.clone(),
                phase: p,
            }),
            Some(p) if p.is_consumable() => match &spec.sync_shape {
                TableSyncShape::Bidirectional => Ok(EventRouteDecision::Bidirectional {
                    logical_table: spec.logical_table.clone(),
                }),
                TableSyncShape::OneWay {
                    source_node_id,
                    target_node_id,
                } => Ok(EventRouteDecision::OneWay {
                    logical_table: spec.logical_table.clone(),
                    source_node_id: source_node_id.clone(),
                    target_node_id: target_node_id.clone(),
                }),
                TableSyncShape::Disabled => unreachable!("validated in LinkRouter::new"),
            },
            other => Err(SyncError::ConfigurationError(format!(
                "table '{}' on link '{}' is not consumable in phase {:?}",
                spec.logical_table, self.scope.link_id, other
            ))),
        }
    }

    /// Separates a polled batch into bidirectional vs one-way events, failing closed if any event
    /// belongs to an unrouted (`TableNotRouted`), deferred (`PendingAdd`..`SnapshotLoading`),
    /// unregistered, `Removed`, or `Failed` table.
    pub fn partition_mixed_batch(&self, events: &[OutboxEvent]) -> SyncResult<MixedBatchPartition> {
        let mut partition = MixedBatchPartition::default();
        for event in events {
            match self.route_event(event)? {
                EventRouteDecision::Bidirectional { .. } => {
                    partition.bidirectional.push(event.clone());
                }
                EventRouteDecision::OneWay { .. } => {
                    partition.one_way.push(event.clone());
                }
                EventRouteDecision::DeferPendingAdd {
                    logical_table,
                    phase,
                } => {
                    return Err(SyncError::ConfigurationError(format!(
                        "event {} for deferred table '{}' in phase {} cannot be applied before SNAPSHOT_COMPLETE",
                        event.event_id, logical_table, phase
                    )));
                }
            }
        }
        Ok(partition)
    }
}

#[cfg(test)]
mod tests {
    use chrono::DateTime;

    use super::*;
    use crate::core::models::{OpType, PkComponent, PkPayload};

    fn link_scope() -> LinkScope {
        LinkScope {
            pipeline_id: "erp-sync".into(),
            link_id: "mysql_to_pg".into(),
            source_node_id: "mysql_main".into(),
            target_node_id: "pg_main".into(),
        }
    }

    fn bidi_spec(logical: &str, physical: &str) -> (String, RoutedTableSpec) {
        (
            logical.into(),
            RoutedTableSpec {
                logical_table: logical.into(),
                physical_source_table: physical.into(),
                sync_shape: TableSyncShape::Bidirectional,
            },
        )
    }

    fn one_way_spec(logical: &str, physical: &str) -> (String, RoutedTableSpec) {
        (
            logical.into(),
            RoutedTableSpec {
                logical_table: logical.into(),
                physical_source_table: physical.into(),
                sync_shape: TableSyncShape::OneWay {
                    source_node_id: "mysql_main".into(),
                    target_node_id: "pg_main".into(),
                },
            },
        )
    }

    fn event_for(event_id: u64, table_name: &str) -> OutboxEvent {
        OutboxEvent {
            event_id,
            source_generation: 1,
            origin_node_id: Some("mysql_main".into()),
            table_name: table_name.into(),
            op_type: OpType::Insert,
            old_pk: None,
            new_pk: Some(PkPayload::new(vec![PkComponent::U64(event_id)])),
            old_row_payload: None,
            new_row_payload: None,
            causality: None,
            created_at: DateTime::UNIX_EPOCH,
        }
    }

    #[test]
    fn mixed_batch_partitions_bidirectional_and_one_way_preserving_order() {
        let effective = BTreeMap::from([
            bidi_spec("users", "t_users"),
            one_way_spec("price_list", "t_price_list"),
        ]);
        let registrations = BTreeMap::from([
            ("users".into(), TableRegistrationPhase::Running),
            ("price_list".into(), TableRegistrationPhase::Ready),
        ]);

        let router = LinkRouter::new(link_scope(), effective, registrations).unwrap();
        router.check_registration_consistency().unwrap();
        assert_eq!(
            router.consumable_tables(),
            BTreeSet::from(["t_users".into(), "t_price_list".into()])
        );
        assert_eq!(
            router.consumable_logical_tables(),
            BTreeSet::from(["users".into(), "price_list".into()])
        );
        assert!(router.deferred_tables().is_empty());
        assert_eq!(
            router.expected_capture_tables(),
            BTreeMap::from([
                ("t_users".into(), TableCaptureMode::Bidirectional),
                ("t_price_list".into(), TableCaptureMode::OneWay),
            ])
        );

        let batch = vec![
            event_for(1, "t_users"),
            event_for(2, "t_price_list"),
            event_for(3, "t_users"),
        ];
        let partitioned = router.partition_mixed_batch(&batch).unwrap();
        assert_eq!(partitioned.total_events(), 3);
        assert_eq!(
            partitioned
                .bidirectional
                .iter()
                .map(|e| e.event_id)
                .collect::<Vec<_>>(),
            vec![1, 3]
        );
        assert_eq!(
            partitioned
                .one_way
                .iter()
                .map(|e| e.event_id)
                .collect::<Vec<_>>(),
            vec![2]
        );
    }

    #[test]
    fn pending_add_through_snapshot_loading_defers_and_blocks_batch_partition() {
        for phase in [
            TableRegistrationPhase::PendingAdd,
            TableRegistrationPhase::Preflight,
            TableRegistrationPhase::InstallCapture,
            TableRegistrationPhase::SnapshotLoading,
        ] {
            let effective = BTreeMap::from([
                bidi_spec("users", "users"),
                one_way_spec("new_items", "new_items"),
            ]);
            let registrations = BTreeMap::from([
                ("users".into(), TableRegistrationPhase::Running),
                ("new_items".into(), phase),
            ]);

            let router = LinkRouter::new(link_scope(), effective, registrations).unwrap();
            router.check_registration_consistency().unwrap();
            assert_eq!(router.consumable_tables(), BTreeSet::from(["users".into()]));
            assert_eq!(
                router.deferred_tables(),
                BTreeSet::from(["new_items".into()])
            );

            let deferred_event = event_for(10, "new_items");
            assert_eq!(
                router.route_event(&deferred_event).unwrap(),
                EventRouteDecision::DeferPendingAdd {
                    logical_table: "new_items".into(),
                    phase,
                }
            );

            // Fail-closed: mixed batch must reject any event for a deferred table.
            let err = router
                .partition_mixed_batch(&[event_for(9, "users"), deferred_event])
                .unwrap_err();
            assert!(matches!(err, SyncError::ConfigurationError(_)));
            assert!(!err.is_retryable());
        }
    }

    #[test]
    fn draining_and_post_snapshot_phases_remain_consumable() {
        for phase in [
            TableRegistrationPhase::SnapshotComplete,
            TableRegistrationPhase::CatchingUp,
            TableRegistrationPhase::Verifying,
            TableRegistrationPhase::Ready,
            TableRegistrationPhase::Running,
            TableRegistrationPhase::Draining,
        ] {
            let effective = BTreeMap::from([bidi_spec("orders", "orders")]);
            let registrations = BTreeMap::from([("orders".into(), phase)]);
            let router = LinkRouter::new(link_scope(), effective, registrations).unwrap();
            assert_eq!(
                router.consumable_tables(),
                BTreeSet::from(["orders".into()])
            );
            assert!(router.deferred_tables().is_empty());
            let event = event_for(42, "orders");
            assert_eq!(
                router.route_event(&event).unwrap(),
                EventRouteDecision::Bidirectional {
                    logical_table: "orders".into(),
                }
            );
            let partitioned = router.partition_mixed_batch(&[event]).unwrap();
            assert_eq!(partitioned.bidirectional.len(), 1);
            assert!(partitioned.one_way.is_empty());
        }
    }

    #[test]
    fn registration_drift_reports_pending_add_and_pending_remove_and_ignores_removed() {
        let effective = BTreeMap::from([
            bidi_spec("users", "users"),
            one_way_spec("new_orders", "new_orders"),
            one_way_spec("readded_table", "readded_table"),
        ]);
        let registrations = BTreeMap::from([
            ("users".into(), TableRegistrationPhase::Running),
            ("legacy_active".into(), TableRegistrationPhase::Running),
            ("legacy_draining".into(), TableRegistrationPhase::Draining),
            ("readded_table".into(), TableRegistrationPhase::Removed),
            ("already_removed".into(), TableRegistrationPhase::Removed),
        ]);

        let router = LinkRouter::new(link_scope(), effective, registrations).unwrap();
        let drift = router.registration_drift();
        assert_eq!(
            drift.pending_add,
            BTreeSet::from(["new_orders".into(), "readded_table".into()])
        );
        assert_eq!(
            drift.pending_remove,
            BTreeSet::from(["legacy_active".into(), "legacy_draining".into()])
        );
        let err = router.check_registration_consistency().unwrap_err();
        assert!(matches!(err, SyncError::ConfigurationError(_)));
        assert!(!err.is_retryable());
    }

    #[test]
    fn unrouted_and_non_consumable_tables_fail_closed() {
        let effective = BTreeMap::from([
            bidi_spec("users", "users"),
            one_way_spec("broken_table", "broken_table"),
            one_way_spec("removed_in_cfg", "removed_in_cfg"),
            one_way_spec("missing_reg", "missing_reg"),
        ]);
        let registrations = BTreeMap::from([
            ("users".into(), TableRegistrationPhase::Running),
            ("broken_table".into(), TableRegistrationPhase::Failed),
            ("removed_in_cfg".into(), TableRegistrationPhase::Removed),
        ]);

        let router = LinkRouter::new(link_scope(), effective, registrations).unwrap();
        assert_eq!(router.consumable_tables(), BTreeSet::from(["users".into()]));

        // Residual trigger event for an excluded/unrouted table -> TableNotRouted (PauseTable, non-retryable).
        let unrouted_ev = event_for(100, "audit_log");
        let err = router.route_event(&unrouted_ev).unwrap_err();
        assert!(matches!(err, SyncError::TableNotRouted(_)));
        assert!(!err.is_retryable());
        assert!(matches!(
            router.partition_mixed_batch(&[event_for(1, "users"), unrouted_ev]),
            Err(SyncError::TableNotRouted(_))
        ));

        // Tables in effective set whose registration is Failed, Removed, or missing must also fail closed.
        for bad_table in ["broken_table", "removed_in_cfg", "missing_reg"] {
            let ev = event_for(101, bad_table);
            assert!(matches!(
                router.route_event(&ev),
                Err(SyncError::ConfigurationError(_))
            ));
            assert!(matches!(
                router.partition_mixed_batch(&[ev]),
                Err(SyncError::ConfigurationError(_))
            ));
        }
    }

    #[test]
    fn router_constructor_rejects_invalid_scope_and_table_mappings() {
        let bad_scope = LinkScope {
            source_node_id: "pg_main".into(),
            target_node_id: "pg_main".into(),
            ..link_scope()
        };
        assert!(matches!(
            LinkRouter::new(bad_scope, BTreeMap::new(), BTreeMap::new()),
            Err(SyncError::ConfigurationError(_))
        ));

        // Disabled table cannot be in effective set.
        let disabled = BTreeMap::from([(
            "t".into(),
            RoutedTableSpec {
                logical_table: "t".into(),
                physical_source_table: "t".into(),
                sync_shape: TableSyncShape::Disabled,
            },
        )]);
        assert!(matches!(
            LinkRouter::new(link_scope(), disabled, BTreeMap::new()),
            Err(SyncError::ConfigurationError(_))
        ));

        // OneWay direction mismatch rejected.
        let wrong_dir = BTreeMap::from([(
            "t".into(),
            RoutedTableSpec {
                logical_table: "t".into(),
                physical_source_table: "t".into(),
                sync_shape: TableSyncShape::OneWay {
                    source_node_id: "pg_main".into(),
                    target_node_id: "mysql_main".into(),
                },
            },
        )]);
        assert!(matches!(
            LinkRouter::new(link_scope(), wrong_dir, BTreeMap::new()),
            Err(SyncError::ConfigurationError(_))
        ));

        // Duplicate physical_source_table mapping rejected.
        let dup_phys =
            BTreeMap::from([bidi_spec("a", "shared_phys"), bidi_spec("b", "shared_phys")]);
        assert!(matches!(
            LinkRouter::new(link_scope(), dup_phys, BTreeMap::new()),
            Err(SyncError::ConfigurationError(_))
        ));
    }
}
