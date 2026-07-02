from __future__ import annotations

from typing import Any

from models import AuditConfig, PermissionSetRecord
from utils import as_list


def evaluate_required_policies(record: PermissionSetRecord, config: AuditConfig) -> dict[str, Any]:
    expected = list(config.required_customer_managed_policies)
    attached = {item.get("Name", "") for item in record.customer_managed_policies}
    found = [name for name in expected if name in attached]
    missing = [name for name in expected if name not in attached]
    if not expected or not missing:
        status = "Aderente"
    elif found:
        status = "Aderência parcial"
    else:
        status = "Não Aderente"
    return {"status": status, "expected": expected, "found": found, "missing": missing}


def _condition_summary(condition: Any) -> list[dict[str, Any]]:
    if not isinstance(condition, dict):
        return []
    summary: list[dict[str, Any]] = []
    for operator, entries in condition.items():
        if not isinstance(entries, dict):
            continue
        for key, value in entries.items():
            summary.append({"operator": operator, "key": key, "value": value})
    return summary


def _is_perimeter_key(key: str, config: AuditConfig) -> bool:
    return key.casefold() in {item.casefold() for item in config.perimeter_condition_keys}


def _has_star(value: Any) -> bool:
    return "*" in as_list(value)


def evaluate_inline_perimeter(record: PermissionSetRecord, config: AuditConfig) -> dict[str, Any]:
    statements = as_list(record.inline_policy.get("Statement")) if record.inline_policy else []
    conditions_evaluated: list[dict[str, Any]] = []
    broad: list[dict[str, Any]] = []
    partial: list[dict[str, Any]] = []
    negative_operators = {item.casefold() for item in config.negative_condition_operators}

    for index, statement in enumerate(statements):
        if not isinstance(statement, dict):
            continue
        condition_items = _condition_summary(statement.get("Condition"))
        for item in condition_items:
            conditions_evaluated.append({"statement_index": index, **item})
        perimeter_items = [item for item in condition_items if _is_perimeter_key(item["key"], config)]
        if str(statement.get("Effect", "")).casefold() != "deny" or not perimeter_items:
            continue
        action_is_broad = "NotAction" not in statement and _has_star(statement.get("Action"))
        resource_is_broad = _has_star(statement.get("Resource"))
        has_negative_logic = any(item["operator"].casefold() in negative_operators for item in perimeter_items)
        match = {"statement_index": index, "statement": statement, "perimeter_conditions": perimeter_items}
        if action_is_broad and resource_is_broad and has_negative_logic:
            broad.append(match)
        else:
            partial.append(match)

    if broad:
        status = "Deny amplo"
        reason = "Há Deny com Action e Resource amplos e condição negativa de perímetro."
        matched = broad + partial
    elif partial:
        status = "Deny parcial"
        reason = "Há Deny condicionado ao perímetro, mas ele não cobre todas as actions/resources com lógica negativa."
        matched = partial
    else:
        status = "Nenhum Deny de perímetro"
        reason = "Não foi encontrado Deny com condition key de perímetro configurada."
        matched = []
    return {
        "status": status,
        "reason": reason,
        "matched_statements": matched,
        "conditions_evaluated": conditions_evaluated,
    }


def evaluate_privileged_access(record: PermissionSetRecord, config: AuditConfig) -> dict[str, Any]:
    evidence: list[dict[str, Any]] = []
    for policy in record.aws_managed_policies:
        name = policy.get("Name") or str(policy.get("Arn", "")).rsplit("/", 1)[-1]
        if name in config.privileged_aws_managed_policies:
            evidence.append({"source": "AWS managed policy", "name": name})
    for policy in record.customer_managed_policies:
        name = policy.get("Name", "")
        if name in config.privileged_customer_managed_policies:
            evidence.append({"source": "customer managed policy", "name": name, "path": policy.get("Path", "/")})
    statements = as_list(record.inline_policy.get("Statement")) if record.inline_policy else []
    for index, statement in enumerate(statements):
        if not isinstance(statement, dict):
            continue
        if (
            str(statement.get("Effect", "")).casefold() == "allow"
            and _has_star(statement.get("Action"))
            and _has_star(statement.get("Resource"))
        ):
            evidence.append({"source": "inline policy", "statement_index": index, "reason": "Allow com Action e Resource amplos"})
    return {"is_privileged": bool(evidence), "evidence": evidence}


def evaluate_record(record: PermissionSetRecord, config: AuditConfig) -> None:
    if record.error:
        record.audit = {"status": "Erro", "reason": "Permission Set não pôde ser extraído."}
        return
    record.audit = {
        "required_customer_managed_policies": evaluate_required_policies(record, config),
        "inline_policy_perimeter": evaluate_inline_perimeter(record, config),
        "privileged_access": evaluate_privileged_access(record, config),
    }
