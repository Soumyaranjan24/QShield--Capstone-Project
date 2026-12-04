"""Enumerations for QShield Cryptographic Migration Engine."""

from enum import Enum


class Language(str, Enum):
    PYTHON = "python"
    JAVA = "java"
    C = "c"
    CPP = "cpp"
    UNKNOWN = "unknown"


class CryptoOperation(str, Enum):
    PASSWORD_HASHING = "password_hashing"
    PASSWORD_VERIFICATION = "password_verification"
    GENERAL_HASHING = "general_hashing"
    DATA_ENCRYPTION = "data_encryption"
    DATA_DECRYPTION = "data_decryption"
    DIGITAL_SIGNATURE = "digital_signature"
    SIGNATURE_VERIFICATION = "signature_verification"
    KEY_GENERATION = "key_generation"
    KEY_DERIVATION = "key_derivation"
    RANDOM_GENERATION = "random_generation"
    MESSAGE_AUTHENTICATION = "message_authentication"
    TLS_CONFIGURATION = "tls_configuration"
    KEY_MANAGEMENT = "key_management"
    NON_SECURITY_CHECKSUM = "non_security_checksum"
    NON_SECURITY_RANDOM = "non_security_random"
    UNKNOWN = "unknown"


class MigrationLifecycle(str, Enum):
    PENDING = "PENDING"
    QUEUED = "QUEUED"
    ANALYZING = "ANALYZING"
    TRANSFORMING = "TRANSFORMING"
    VALIDATING = "VALIDATING"
    PACKAGING = "PACKAGING"
    COMPLETED = "COMPLETED"
    PARTIAL = "PARTIAL"
    FAILED = "FAILED"
    CANCELLED = "CANCELLED"
    MANUAL_REVIEW = "MANUAL_REVIEW"


ALLOWED_LIFECYCLE_TRANSITIONS: dict[MigrationLifecycle, set[MigrationLifecycle]] = {
    MigrationLifecycle.PENDING: {
        MigrationLifecycle.QUEUED,
        MigrationLifecycle.ANALYZING,
        MigrationLifecycle.CANCELLED,
        MigrationLifecycle.FAILED,
    },
    MigrationLifecycle.QUEUED: {
        MigrationLifecycle.ANALYZING,
        MigrationLifecycle.CANCELLED,
        MigrationLifecycle.FAILED,
    },
    MigrationLifecycle.ANALYZING: {
        MigrationLifecycle.TRANSFORMING,
        MigrationLifecycle.MANUAL_REVIEW,
        MigrationLifecycle.FAILED,
        MigrationLifecycle.CANCELLED,
    },
    MigrationLifecycle.TRANSFORMING: {
        MigrationLifecycle.VALIDATING,
        MigrationLifecycle.PARTIAL,
        MigrationLifecycle.MANUAL_REVIEW,
        MigrationLifecycle.FAILED,
        MigrationLifecycle.CANCELLED,
    },
    MigrationLifecycle.VALIDATING: {
        MigrationLifecycle.PACKAGING,
        MigrationLifecycle.PARTIAL,
        MigrationLifecycle.FAILED,
        MigrationLifecycle.CANCELLED,
    },
    MigrationLifecycle.PACKAGING: {
        MigrationLifecycle.COMPLETED,
        MigrationLifecycle.PARTIAL,
        MigrationLifecycle.FAILED,
    },
    MigrationLifecycle.COMPLETED: {
        MigrationLifecycle.QUEUED,  # retry / re-run
    },
    MigrationLifecycle.PARTIAL: {
        MigrationLifecycle.QUEUED,
    },
    MigrationLifecycle.FAILED: {
        MigrationLifecycle.QUEUED,
    },
    MigrationLifecycle.CANCELLED: {
        MigrationLifecycle.QUEUED,
    },
    MigrationLifecycle.MANUAL_REVIEW: {
        MigrationLifecycle.QUEUED,
    },
}


class ValidationStatus(str, Enum):
    PASSED = "PASSED"
    FAILED = "FAILED"
    PARTIAL = "PARTIAL"
    NOT_RUN = "NOT_RUN"
    MANUAL_REVIEW = "MANUAL_REVIEW"


class PostMigrationStatus(str, Enum):
    RESOLVED = "RESOLVED"
    REMAINING = "REMAINING"
    NEW = "NEW"
    NOT_VERIFIED = "NOT_VERIFIED"
    MANUAL_REVIEW = "MANUAL_REVIEW"


class RecipeStatus(str, Enum):
    DRAFT = "DRAFT"
    IMPLEMENTED = "IMPLEMENTED"
    TESTED = "TESTED"
    REVIEWED = "REVIEWED"
    READY = "READY"
    DEPRECATED = "DEPRECATED"


class FindingDisposition(str, Enum):
    ELIGIBLE = "ELIGIBLE"
    TRANSFORMED = "TRANSFORMED"
    FAILED = "FAILED"
    MANUAL_REVIEW = "MANUAL_REVIEW"
    SKIPPED = "SKIPPED"
    NOT_APPLICABLE = "NOT_APPLICABLE"
