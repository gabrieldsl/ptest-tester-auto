from __future__ import annotations

import json
import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from typing import Any

from aws_client import IdentityCenterClient
from models import AuditConfig, PermissionSetRecord
from utils import chunks


class PermissionSetExtractor:
    def __init__(self, aws: IdentityCenterClient, config: AuditConfig) -> None:
        self.aws = aws
        self.config = config
        self.logger = logging.getLogger(__name__)

    def extract_all(self, instance_arn: str) -> list[PermissionSetRecord]:
        arns = self.aws.paginate(
            "list_permission_sets", "PermissionSets", InstanceArn=instance_arn
        )
        records: list[PermissionSetRecord] = []
        for index, arn_chunk in enumerate(chunks(arns, self.config.chunk_size), start=1):
            self.logger.info(
                "Processando chunk",
                extra={"context": {"chunk": index, "items": len(arn_chunk)}},
            )
            with ThreadPoolExecutor(max_workers=min(self.config.max_workers, 5)) as executor:
                futures = {
                    executor.submit(self._extract_one, instance_arn, arn): arn
                    for arn in arn_chunk
                }
                for future in as_completed(futures):
                    arn = futures[future]
                    try:
                        records.append(future.result())
                    except Exception as error:
                        self.logger.exception(
                            "Falha ao extrair Permission Set",
                            extra={"context": {"permission_set_arn": arn}},
                        )
                        records.append(
                            PermissionSetRecord(
                                permission_set_arn=arn,
                                error={"stage": "extraction", "type": type(error).__name__, "message": str(error)},
                            )
                        )
        return sorted(records, key=lambda item: (item.permission_set_name.lower(), item.permission_set_arn))

    def _extract_one(self, instance_arn: str, arn: str) -> PermissionSetRecord:
        common = {"InstanceArn": instance_arn, "PermissionSetArn": arn}
        details = self.aws.call("describe_permission_set", **common)["PermissionSet"]
        aws_policies = self.aws.paginate(
            "list_managed_policies_in_permission_set", "AttachedManagedPolicies", **common
        )
        customer_policies = self.aws.paginate(
            "list_customer_managed_policy_references_in_permission_set",
            "CustomerManagedPolicyReferences",
            **common,
        )
        inline_response = self.aws.call("get_inline_policy_for_permission_set", **common)
        boundary_response = self.aws.call("get_permissions_boundary_for_permission_set", **common)
        return PermissionSetRecord(
            permission_set_arn=arn,
            permission_set_name=details.get("Name", ""),
            description=details.get("Description", ""),
            aws_managed_policies=aws_policies,
            customer_managed_policies=customer_policies,
            inline_policy=self._parse_inline_policy(inline_response.get("InlinePolicy", "")),
            permissions_boundary=boundary_response.get("PermissionsBoundary") or {},
        )

    @staticmethod
    def _parse_inline_policy(value: str | dict[str, Any] | None) -> dict[str, Any]:
        if not value:
            return {}
        if isinstance(value, dict):
            return value
        parsed = json.loads(value)
        if not isinstance(parsed, dict):
            raise ValueError("Inline Policy não é um objeto JSON")
        return parsed
