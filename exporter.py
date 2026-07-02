from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from openpyxl import Workbook
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.table import Table, TableStyleInfo

from models import PermissionSetRecord


def export_json(records: list[PermissionSetRecord], output_path: str) -> None:
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps([record.to_dict() for record in records], ensure_ascii=False, indent=2, default=str),
        encoding="utf-8",
    )


def _excel_row(record: PermissionSetRecord) -> list[Any]:
    if record.error:
        return [record.permission_set_name, record.permission_set_arn, "Erro", "Erro", "", "Erro", None, "Não calculado", record.error["message"], 0, 0, "Não", "Não"]
    required = record.audit["required_customer_managed_policies"]
    perimeter = record.audit["inline_policy_perimeter"]
    privileged = record.audit["privileged_access"]
    risk = record.audit["risk"]
    return [
        record.permission_set_name,
        record.permission_set_arn,
        "Sim" if privileged["is_privileged"] else "Não",
        required["status"],
        ", ".join(required["missing"]),
        perimeter["status"],
        risk["score"],
        risk["classification"],
        risk["summary"],
        len(record.aws_managed_policies),
        len(record.customer_managed_policies),
        "Sim" if record.inline_policy else "Não",
        "Sim" if record.permissions_boundary else "Não",
    ]


def export_excel(records: list[PermissionSetRecord], output_path: str) -> None:
    headers = [
        "Permission Set", "ARN", "Privilegiado", "Aderência policies obrigatórias",
        "Policies faltantes", "Restrição de perímetro", "Score de risco",
        "Classificação de risco", "Resumo", "Qtd. AWS Managed Policies",
        "Qtd. Customer Managed Policies", "Possui Inline Policy", "Possui Permissions Boundary",
    ]
    workbook = Workbook()
    sheet = workbook.active
    sheet.title = "Auditoria"
    sheet.append(headers)
    for record in records:
        sheet.append(_excel_row(record))

    header_fill = PatternFill("solid", fgColor="1F4E78")
    for cell in sheet[1]:
        cell.font = Font(color="FFFFFF", bold=True)
        cell.fill = header_fill
        cell.alignment = Alignment(horizontal="center", vertical="center")
    sheet.freeze_panes = "A2"
    sheet.auto_filter.ref = sheet.dimensions
    if records:
        table = Table(displayName="PermissionSetAudit", ref=sheet.dimensions)
        table.tableStyleInfo = TableStyleInfo(name="TableStyleMedium2", showRowStripes=True)
        sheet.add_table(table)
    widths = [28, 70, 14, 28, 40, 28, 14, 22, 80, 24, 29, 22, 30]
    for index, width in enumerate(widths, start=1):
        sheet.column_dimensions[get_column_letter(index)].width = width
    for row in sheet.iter_rows(min_row=2):
        for cell in row:
            cell.alignment = Alignment(vertical="top", wrap_text=True)
    path = Path(output_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    workbook.save(path)
