"""Shared builders for service and HTTP tests."""

from engineering_guardian.config import Settings
from engineering_guardian.models.contracts import ProjectProfile
from engineering_guardian.models.enums import ApplicationType, DataSensitivity, RiskLevel
from engineering_guardian.orchestration.service import GuardianService

TOKEN = "local-test-token-aaaaaaaaaaaaaaaaaaaa"


def settings(**overrides: object) -> Settings:
    values: dict[str, object] = {
        "auth_token": TOKEN,
        "host": "127.0.0.1",
        "port": 8000,
        "public_base_url": "http://127.0.0.1:8000",
        "issuer_url": "http://127.0.0.1:8000",
        "allowed_hosts": ["127.0.0.1:*", "localhost:*", "testserver", "testserver:*"],
        "allowed_origins": ["http://127.0.0.1:*", "http://localhost:*", "http://testserver"],
        "environment": "local",
        "rate_limit_requests": 1000,
        "log_level": "WARNING",
    }
    values.update(overrides)
    return Settings.model_validate(values)


def profile(**overrides: object) -> ProjectProfile:
    values: dict[str, object] = {
        "name": "sample",
        "languages": ["python"],
        "frameworks": ["fastapi"],
        "application_type": ApplicationType.API,
        "data_sensitivity": DataSensitivity.INTERNAL,
        "deployment_environment": "local",
    }
    values.update(overrides)
    return ProjectProfile.model_validate(values)


def service() -> GuardianService:
    return GuardianService()


HIGH = RiskLevel.HIGH
