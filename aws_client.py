from __future__ import annotations

import logging
from typing import Any

import boto3
from botocore.config import Config

from models import AuditConfig
from utils import call_with_retry


class IdentityCenterClient:
    def __init__(self, config: AuditConfig) -> None:
        self.config = config
        self.logger = logging.getLogger(__name__)
        session = boto3.Session(profile_name=config.profile_name, region_name=config.region_name)
        self.client = session.client(
            "sso-admin",
            config=Config(retries={"max_attempts": 0}, user_agent_extra="permission-set-audit/1.0"),
        )

    def call(self, method_name: str, **kwargs: Any) -> dict[str, Any]:
        method = getattr(self.client, method_name)
        return call_with_retry(
            lambda: method(**kwargs), self.config.retry, method_name, self.logger
        )

    def paginate(self, method_name: str, result_key: str, **kwargs: Any) -> list[Any]:
        def collect() -> list[Any]:
            paginator = self.client.get_paginator(method_name)
            values: list[Any] = []
            for page in paginator.paginate(**kwargs):
                values.extend(page.get(result_key, []))
            return values

        return call_with_retry(collect, self.config.retry, method_name, self.logger)

    def discover_instance_arn(self) -> str:
        instances = self.paginate("list_instances", "Instances")
        if not instances:
            raise RuntimeError("Nenhuma instância do IAM Identity Center foi encontrada")
        if len(instances) > 1:
            self.logger.warning(
                "Mais de uma instância encontrada; usando a primeira",
                extra={"context": {"count": len(instances)}},
            )
        return instances[0]["InstanceArn"]
