from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any


@dataclass(frozen=True)
class RetryConfig:
    max_retries: int
    base_delay_seconds: float
    max_delay_seconds: float
    jitter_seconds: float


@dataclass(frozen=True)
class RiskConfig:
    privileged_weight: int
    non_compliant_weight: int
    partial_compliance_weight: int
    no_perimeter_weight: int
    partial_perimeter_weight: int
    thresholds: dict[str, int]


@dataclass(frozen=True)
class AuditConfig:
    profile_name: str
    region_name: str
    json_output: str
    excel_output: str
    required_customer_managed_policies: tuple[str, ...]
    max_workers: int
    chunk_size: int
    retry: RetryConfig
    risk: RiskConfig
    privileged_aws_managed_policies: frozenset[str]
    privileged_customer_managed_policies: frozenset[str]
    perimeter_condition_keys: frozenset[str]
    negative_condition_operators: frozenset[str]


@dataclass
class PermissionSetRecord:
    permission_set_arn: str
    permission_set_name: str = ""
    description: str = ""
    aws_managed_policies: list[dict[str, Any]] = field(default_factory=list)
    customer_managed_policies: list[dict[str, Any]] = field(default_factory=list)
    inline_policy: dict[str, Any] = field(default_factory=dict)
    permissions_boundary: dict[str, Any] = field(default_factory=dict)
    audit: dict[str, Any] = field(default_factory=dict)
    error: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
