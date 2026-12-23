"""Public decision states and project taxonomy."""

from enum import StrEnum


class RiskLevel(StrEnum):
    LOW = "LOW"
    MEDIUM = "MEDIUM"
    HIGH = "HIGH"
    CRITICAL = "CRITICAL"


class CheckStatus(StrEnum):
    PASS = "PASS"  # nosec B105  # check status, not a credential
    FAIL = "FAIL"
    NOT_RUN = "NOT_RUN"
    INCONCLUSIVE = "INCONCLUSIVE"
    NOT_APPLICABLE = "NOT_APPLICABLE"


class ReadinessStatus(StrEnum):
    VERIFIED = "VERIFIED"
    BLOCKED = "BLOCKED"
    PARTIALLY_VERIFIED = "PARTIALLY_VERIFIED"
    UNVERIFIED = "UNVERIFIED"


class Severity(StrEnum):
    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"


class Confidence(StrEnum):
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"


class ApplicationType(StrEnum):
    WEB = "web"
    API = "api"
    SERVICE = "service"
    FRONTEND = "frontend"
    MCP = "mcp"
    LIBRARY = "library"
    CLI = "cli"
    INFRASTRUCTURE = "infrastructure"
    DOCUMENTATION = "documentation"
    CHAT = "chat"
    AGENT = "agent"
    RAG = "rag"
    VOICE = "voice"
    REALTIME = "realtime"
    STATIC = "static"


class DataSensitivity(StrEnum):
    PUBLIC = "public"
    INTERNAL = "internal"
    CONFIDENTIAL = "confidential"
    REGULATED = "regulated"


class DetailLevel(StrEnum):
    SUMMARY = "summary"
    FULL = "full"


class FindingOrigin(StrEnum):
    """Where a finding came from. An origin is not a severity."""

    DETERMINISTIC = "DETERMINISTIC"
    AI_ASSISTED = "AI_ASSISTED"
    UNVERIFIED_SUSPICION = "UNVERIFIED_SUSPICION"


class CostTier(StrEnum):
    """Relative model cost. A tier is not a price."""

    ECONOMY = "economy"
    STANDARD = "standard"
    PREMIUM = "premium"


class LatencyPreference(StrEnum):
    LOW = "low"
    BALANCED = "balanced"
    QUALITY = "quality"


class EvidenceTrust(StrEnum):
    """How a check record was obtained. A caller label cannot raise this on its own."""

    TRUSTED_CI_EVIDENCE = "TRUSTED_CI_EVIDENCE"
    LOCALLY_REPORTED_EVIDENCE = "LOCALLY_REPORTED_EVIDENCE"
    AGENT_ASSERTION = "AGENT_ASSERTION"
    UNVERIFIED = "UNVERIFIED"


class RegressionClass(StrEnum):
    INTRODUCED = "INTRODUCED"
    PRE_EXISTING = "PRE_EXISTING"
    RESOLVED = "RESOLVED"
    REGRESSED = "REGRESSED"
    UNDETERMINED = "UNDETERMINED"


RISK_RANK: dict[RiskLevel, int] = {
    RiskLevel.LOW: 1,
    RiskLevel.MEDIUM: 2,
    RiskLevel.HIGH: 3,
    RiskLevel.CRITICAL: 4,
}

SENSITIVITY_RANK: dict[DataSensitivity, int] = {
    DataSensitivity.PUBLIC: 1,
    DataSensitivity.INTERNAL: 2,
    DataSensitivity.CONFIDENTIAL: 3,
    DataSensitivity.REGULATED: 4,
}

SEVERITY_RANK: dict[Severity, int] = {
    Severity.CRITICAL: 0,
    Severity.HIGH: 1,
    Severity.MEDIUM: 2,
    Severity.LOW: 3,
    Severity.INFO: 4,
}
