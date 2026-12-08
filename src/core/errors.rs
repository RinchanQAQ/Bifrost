use thiserror::Error;

use super::models::{MAX_PK_COMPONENTS, MAX_PK_CONTENT_BYTES, MAX_PK_PAYLOAD_BYTES, PkTypeTag};

pub type SyncResult<T> = Result<T, SyncError>;

#[derive(Debug, Error)]
pub enum PkCodecError {
    #[error("unsupported PkPayload version {0}")]
    UnsupportedVersion(u8),
    #[error("PkPayload component count {0} is outside 1..={MAX_PK_COMPONENTS}")]
    InvalidComponentCount(usize),
    #[error("PkPayload size {0} exceeds {MAX_PK_PAYLOAD_BYTES} bytes")]
    PayloadTooLarge(usize),
    #[error("PkPayload component contents total {0} bytes, exceeding {MAX_PK_CONTENT_BYTES}")]
    ContentTooLarge(usize),
    #[error("truncated PkPayload {0}")]
    Truncated(&'static str),
    #[error("unknown PkPayload type tag 0x{0:02x}")]
    UnknownTypeTag(u8),
    #[error("invalid UTF-8 in PkPayload component")]
    InvalidUtf8(#[from] std::str::Utf8Error),
    #[error("invalid PkPayload value for {0:?}")]
    InvalidValue(PkTypeTag),
    #[error("PkPayload has {0} trailing bytes")]
    TrailingBytes(usize),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ConstraintKind {
    ForeignKey,
    Other,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TransactionKind {
    Deadlock,
    LockConflict,
    LeaseLost,
    Other,
}

/// Retryable classes are still subject to the pipeline's retry budget.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RetryDisposition {
    ReconnectWithBackoff,
    RetryTransaction,
    RetryAfterDelay,
    RetryAfterDependencies,
    PausePipeline,
    /// Keep the event pending and block only the affected keys.
    PauseAffectedKeys,
    /// Pause synchronization for the unrouted table, keep the event pending, and alert.
    PauseTable,
    /// Refresh the source evidence within a bounded retry budget.
    RetryAfterEvidenceRefresh,
    DeadLetter,
}

#[derive(Debug, Error)]
pub enum SyncError {
    #[error("connection error: {0}")]
    ConnectionError(String),
    #[error("authentication or authorization error: {0}")]
    AuthenticationError(String),
    #[error("schema mismatch: {0}")]
    SchemaMismatch(String),
    #[error("data conversion error: {0}")]
    DataConversionError(String),
    #[error("constraint violation ({kind:?}): {message}")]
    ConstraintViolation {
        kind: ConstraintKind,
        message: String,
    },
    #[error("transaction error ({kind:?}): {message}")]
    TransactionError {
        kind: TransactionKind,
        message: String,
    },
    #[error("serialization error: {0}")]
    SerializationError(#[source] anyhow::Error),
    #[error("configuration error: {0}")]
    ConfigurationError(String),
    #[error("unsupported operation: {0}")]
    UnsupportedOperation(String),
    #[error("lease lost: {0}")]
    LeaseLost(String),
    #[error("invalid event origin: {0}")]
    InvalidEventOrigin(String),
    #[error("loop guard violation: {0}")]
    LoopGuardViolation(String),
    #[error("payload limit exceeded: {0}")]
    PayloadLimitExceeded(String),
    #[error("payload verification failed: {0}")]
    PayloadVerificationFailed(String),
    #[error("conflict detected: {0}")]
    ConflictDetected(String),
    #[error("conflict pending: {0}")]
    ConflictPending(String),
    #[error("table not routed: {0}")]
    TableNotRouted(String),
}

impl From<PkCodecError> for SyncError {
    fn from(error: PkCodecError) -> Self {
        Self::SerializationError(error.into())
    }
}

impl SyncError {
    pub fn retry_disposition(&self) -> RetryDisposition {
        match self {
            Self::ConnectionError(_) => RetryDisposition::ReconnectWithBackoff,
            Self::TransactionError { kind, .. } => match kind {
                TransactionKind::Deadlock => RetryDisposition::RetryTransaction,
                TransactionKind::LockConflict => RetryDisposition::RetryAfterDelay,
                TransactionKind::LeaseLost | TransactionKind::Other => {
                    RetryDisposition::PausePipeline
                }
            },
            Self::ConstraintViolation {
                kind: ConstraintKind::ForeignKey,
                ..
            } => RetryDisposition::RetryAfterDependencies,
            Self::AuthenticationError(_)
            | Self::SchemaMismatch(_)
            | Self::ConfigurationError(_)
            | Self::UnsupportedOperation(_)
            | Self::LeaseLost(_)
            | Self::InvalidEventOrigin(_)
            | Self::LoopGuardViolation(_)
            | Self::PayloadLimitExceeded(_) => RetryDisposition::PausePipeline,
            Self::ConflictDetected(_) | Self::ConflictPending(_) => {
                RetryDisposition::PauseAffectedKeys
            }
            Self::TableNotRouted(_) => RetryDisposition::PauseTable,
            Self::PayloadVerificationFailed(_) => RetryDisposition::RetryAfterEvidenceRefresh,
            Self::DataConversionError(_)
            | Self::SerializationError(_)
            | Self::ConstraintViolation { .. } => RetryDisposition::DeadLetter,
        }
    }

    pub fn is_retryable(&self) -> bool {
        !matches!(
            self.retry_disposition(),
            RetryDisposition::PausePipeline
                | RetryDisposition::PauseAffectedKeys
                | RetryDisposition::PauseTable
                | RetryDisposition::DeadLetter
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_transient_and_permanent_failures() {
        use RetryDisposition::*;

        let transaction = |kind| SyncError::TransactionError {
            kind,
            message: String::new(),
        };
        let constraint = |kind| SyncError::ConstraintViolation {
            kind,
            message: String::new(),
        };
        for (error, expected, retryable) in [
            (
                SyncError::ConnectionError("disconnected".into()),
                ReconnectWithBackoff,
                true,
            ),
            (
                transaction(TransactionKind::Deadlock),
                RetryTransaction,
                true,
            ),
            (
                transaction(TransactionKind::LockConflict),
                RetryAfterDelay,
                true,
            ),
            (
                constraint(ConstraintKind::ForeignKey),
                RetryAfterDependencies,
                true,
            ),
            (
                transaction(TransactionKind::LeaseLost),
                PausePipeline,
                false,
            ),
            (transaction(TransactionKind::Other), PausePipeline, false),
            (
                SyncError::AuthenticationError("permission denied".into()),
                PausePipeline,
                false,
            ),
            (
                SyncError::SchemaMismatch("column dropped".into()),
                PausePipeline,
                false,
            ),
            (
                SyncError::ConfigurationError("missing target".into()),
                PausePipeline,
                false,
            ),
            (
                SyncError::UnsupportedOperation("truncate".into()),
                PausePipeline,
                false,
            ),
            (
                SyncError::DataConversionError("out of range".into()),
                DeadLetter,
                false,
            ),
            (constraint(ConstraintKind::Other), DeadLetter, false),
            (SyncError::LeaseLost(String::new()), PausePipeline, false),
            (
                SyncError::InvalidEventOrigin(String::new()),
                PausePipeline,
                false,
            ),
            (
                SyncError::LoopGuardViolation(String::new()),
                PausePipeline,
                false,
            ),
            (
                SyncError::PayloadLimitExceeded(String::new()),
                PausePipeline,
                false,
            ),
            (
                SyncError::PayloadVerificationFailed(String::new()),
                RetryAfterEvidenceRefresh,
                true,
            ),
            (
                SyncError::ConflictPending(String::new()),
                PauseAffectedKeys,
                false,
            ),
            (
                SyncError::ConflictDetected(String::new()),
                PauseAffectedKeys,
                false,
            ),
            (
                SyncError::TableNotRouted("audit_log".into()),
                PauseTable,
                false,
            ),
            (
                SyncError::from(PkCodecError::UnsupportedVersion(2)),
                DeadLetter,
                false,
            ),
        ] {
            assert_eq!(error.retry_disposition(), expected, "{error}");
            assert_eq!(error.is_retryable(), retryable, "{error}");
        }
    }
}
