from __future__ import annotations

import unittest

from evaluator import evaluate_inline_perimeter, evaluate_privileged_access, evaluate_record
from models import AuditConfig, PermissionSetRecord, RetryConfig, RiskConfig
from risk import calculate_risk


def config() -> AuditConfig:
    return AuditConfig(
        profile_name="cleiton",
        region_name="us-east-1",
        json_output="resultado.json",
        excel_output="resultado.xlsx",
        required_customer_managed_policies=("PolicyPadrao1", "PolicyPadrao2", "PolicyPadrao3"),
        max_workers=5,
        chunk_size=100,
        retry=RetryConfig(5, 0.0, 0.0, 0.0),
        risk=RiskConfig(50, 30, 15, 30, 15, {"Crítico": 80, "Alto": 60, "Médio": 30, "Baixo": 0}),
        privileged_aws_managed_policies=frozenset({"AdministratorAccess"}),
        privileged_customer_managed_policies=frozenset({"CustomAdmin"}),
        perimeter_condition_keys=frozenset({"aws:SourceIp", "aws:SourceVpc", "aws:SourceVpce", "aws:VpcSourceIp"}),
        negative_condition_operators=frozenset({"NotIpAddress", "StringNotEquals", "StringNotLike"}),
    )


class AuditRulesTest(unittest.TestCase):
    def test_broad_perimeter_deny(self) -> None:
        record = PermissionSetRecord(
            "arn:test",
            inline_policy={
                "Statement": {
                    "Effect": "Deny",
                    "Action": "*",
                    "Resource": "*",
                    "Condition": {"NotIpAddress": {"aws:SourceIp": ["10.0.0.0/8"]}},
                }
            },
        )
        result = evaluate_inline_perimeter(record, config())
        self.assertEqual("Deny amplo", result["status"])
        self.assertEqual(1, len(result["matched_statements"]))

    def test_not_action_is_partial(self) -> None:
        record = PermissionSetRecord(
            "arn:test",
            inline_policy={
                "Statement": [{
                    "Effect": "Deny",
                    "NotAction": "execute-api:Invoke",
                    "Resource": "*",
                    "Condition": {"StringNotEquals": {"aws:SourceVpc": "vpc-123"}},
                }]
            },
        )
        self.assertEqual("Deny parcial", evaluate_inline_perimeter(record, config())["status"])

    def test_non_perimeter_deny_is_ignored(self) -> None:
        record = PermissionSetRecord(
            "arn:test",
            inline_policy={"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*", "Condition": {"StringNotEquals": {"aws:PrincipalOrgID": "o-123"}}}},
        )
        self.assertEqual("Nenhum Deny de perímetro", evaluate_inline_perimeter(record, config())["status"])

    def test_privilege_from_managed_and_inline_policy(self) -> None:
        record = PermissionSetRecord(
            "arn:test",
            aws_managed_policies=[{"Name": "AdministratorAccess", "Arn": "arn:aws:iam::aws:policy/AdministratorAccess"}],
            inline_policy={"Statement": {"Effect": "Allow", "Action": ["*"], "Resource": "*"}},
        )
        result = evaluate_privileged_access(record, config())
        self.assertTrue(result["is_privileged"])
        self.assertEqual(2, len(result["evidence"]))

    def test_critical_risk(self) -> None:
        record = PermissionSetRecord(
            "arn:test",
            aws_managed_policies=[{"Name": "AdministratorAccess"}],
            inline_policy={},
        )
        audit_config = config()
        evaluate_record(record, audit_config)
        risk = calculate_risk(record, audit_config)
        self.assertEqual(110, risk["score"])
        self.assertEqual("Crítico", risk["classification"])


if __name__ == "__main__":
    unittest.main()
