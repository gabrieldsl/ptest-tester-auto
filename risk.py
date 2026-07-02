from __future__ import annotations

from typing import Any

from models import AuditConfig, PermissionSetRecord


def calculate_risk(record: PermissionSetRecord, config: AuditConfig) -> dict[str, Any]:
    if record.error:
        return {"score": None, "classification": "Não calculado", "factors": [], "summary": "Falha na extração; risco não calculado."}

    score = 0
    factors: list[dict[str, Any]] = []
    privileged = record.audit["privileged_access"]["is_privileged"]
    compliance = record.audit["required_customer_managed_policies"]["status"]
    perimeter = record.audit["inline_policy_perimeter"]["status"]

    def add(points: int, reason: str) -> None:
        nonlocal score
        score += points
        factors.append({"points": points, "reason": reason})

    if privileged:
        add(config.risk.privileged_weight, "Acesso privilegiado identificado")
    if compliance == "Não Aderente":
        add(config.risk.non_compliant_weight, "Nenhuma policy obrigatória encontrada")
    elif compliance == "Aderência parcial":
        add(config.risk.partial_compliance_weight, "Aderência parcial às policies obrigatórias")
    if perimeter == "Nenhum Deny de perímetro":
        add(config.risk.no_perimeter_weight, "Sem Deny de perímetro")
    elif perimeter == "Deny parcial":
        add(config.risk.partial_perimeter_weight, "Deny de perímetro parcial")

    thresholds = config.risk.thresholds
    if score >= thresholds["Crítico"]:
        classification = "Crítico"
    elif score >= thresholds["Alto"]:
        classification = "Alto"
    elif score >= thresholds["Médio"]:
        classification = "Médio"
    else:
        classification = "Baixo"
    summary = f"Risco {classification.lower()} (score {score}): privilégio={'sim' if privileged else 'não'}, aderência={compliance}, perímetro={perimeter}."
    return {"score": score, "classification": classification, "factors": factors, "summary": summary}
