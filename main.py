from __future__ import annotations

import logging
from pathlib import Path

from aws_client import IdentityCenterClient
from evaluator import evaluate_record
from exporter import export_excel, export_json
from extractor import PermissionSetExtractor
from models import AuditConfig, RetryConfig, RiskConfig
from risk import calculate_risk
from utils import configure_logging

# Toda configuração operacional e toda regra ajustável ficam neste módulo.
AWS_PROFILE = "cleiton"
AWS_REGION = "us-east-1"
BASE_DIR = Path(__file__).resolve().parent
JSON_OUTPUT = str(BASE_DIR / "resultado.json")
EXCEL_OUTPUT = str(BASE_DIR / "resultado.xlsx")

REQUIRED_CUSTOMER_MANAGED_POLICIES = ["PolicyPadrao1", "PolicyPadrao2", "PolicyPadrao3"]
MAX_WORKERS = 5
CHUNK_SIZE = 100
RETRY_MAX_RETRIES = 5
RETRY_BASE_DELAY_SECONDS = 0.5
RETRY_MAX_DELAY_SECONDS = 8.0
RETRY_JITTER_SECONDS = 0.5

PRIVILEGED_AWS_MANAGED_POLICIES = {
    "AdministratorAccess", "PowerUserAccess", "IAMFullAccess", "OrganizationsFullAccess", "SecurityAudit"
}
PRIVILEGED_CUSTOMER_MANAGED_POLICIES = {"CustomAdministratorAccess"}
PERIMETER_CONDITION_KEYS = {"aws:SourceIp", "aws:SourceVpc", "aws:SourceVpce", "aws:VpcSourceIp"}
NEGATIVE_CONDITION_OPERATORS = {
    "NotIpAddress", "StringNotEquals", "StringNotEqualsIfExists", "StringNotLike", "StringNotLikeIfExists"
}

RISK_PRIVILEGED_WEIGHT = 50
RISK_NON_COMPLIANT_WEIGHT = 30
RISK_PARTIAL_COMPLIANCE_WEIGHT = 15
RISK_NO_PERIMETER_WEIGHT = 30
RISK_PARTIAL_PERIMETER_WEIGHT = 15
RISK_THRESHOLDS = {"Crítico": 80, "Alto": 60, "Médio": 30, "Baixo": 0}


def build_config() -> AuditConfig:
    return AuditConfig(
        profile_name=AWS_PROFILE,
        region_name=AWS_REGION,
        json_output=JSON_OUTPUT,
        excel_output=EXCEL_OUTPUT,
        required_customer_managed_policies=tuple(REQUIRED_CUSTOMER_MANAGED_POLICIES),
        max_workers=MAX_WORKERS,
        chunk_size=CHUNK_SIZE,
        retry=RetryConfig(RETRY_MAX_RETRIES, RETRY_BASE_DELAY_SECONDS, RETRY_MAX_DELAY_SECONDS, RETRY_JITTER_SECONDS),
        risk=RiskConfig(
            RISK_PRIVILEGED_WEIGHT, RISK_NON_COMPLIANT_WEIGHT, RISK_PARTIAL_COMPLIANCE_WEIGHT,
            RISK_NO_PERIMETER_WEIGHT, RISK_PARTIAL_PERIMETER_WEIGHT, RISK_THRESHOLDS,
        ),
        privileged_aws_managed_policies=frozenset(PRIVILEGED_AWS_MANAGED_POLICIES),
        privileged_customer_managed_policies=frozenset(PRIVILEGED_CUSTOMER_MANAGED_POLICIES),
        perimeter_condition_keys=frozenset(PERIMETER_CONDITION_KEYS),
        negative_condition_operators=frozenset(NEGATIVE_CONDITION_OPERATORS),
    )


def main() -> int:
    configure_logging()
    logger = logging.getLogger(__name__)
    config = build_config()
    try:
        aws = IdentityCenterClient(config)
        instance_arn = aws.discover_instance_arn()
        logger.info("Instância descoberta", extra={"context": {"instance_arn": instance_arn}})
        records = PermissionSetExtractor(aws, config).extract_all(instance_arn)
        for record in records:
            evaluate_record(record, config)
            record.audit["risk"] = calculate_risk(record, config)
        export_json(records, config.json_output)
        export_excel(records, config.excel_output)
        logger.info(
            "Auditoria concluída",
            extra={"context": {"permission_sets": len(records), "json": config.json_output, "excel": config.excel_output}},
        )
        return 0
    except Exception:
        logger.exception("Falha fatal na auditoria")
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
