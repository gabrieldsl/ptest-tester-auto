# Auditoria de Permission Sets do AWS IAM Identity Center

Solução Python modular que extrai Permission Sets, verifica policies obrigatórias, avalia o Deny de perímetro da Inline Policy, identifica acesso privilegiado e gera um score de risco explicável. Os resultados são gravados em JSON detalhado e Excel filtrável.

## Estrutura

```text
permission_set_audit/
├── main.py          # configuração centralizada e orquestração
├── aws_client.py    # sessão boto3, paginação e chamadas AWS
├── extractor.py     # extração concorrente e processamento em chunks
├── evaluator.py     # aderência, perímetro e acesso privilegiado
├── risk.py          # score, classificação e resumo
├── exporter.py      # exportação JSON e XLSX
├── models.py        # dataclasses de configuração e resultado
├── utils.py         # retry, chunks e logging JSON
├── tests/
│   └── test_audit.py
├── requirements.txt
└── README.md
```

## Pré-requisitos

- Python 3.11 ou superior;
- AWS CLI v2;
- IAM Identity Center habilitado;
- acesso de leitura às operações `sso-admin:ListInstances`, `ListPermissionSets`, `DescribePermissionSet`, `ListManagedPoliciesInPermissionSet`, `ListCustomerManagedPolicyReferencesInPermissionSet`, `GetInlinePolicyForPermissionSet` e `GetPermissionsBoundaryForPermissionSet`.

## Configurar o profile `cleiton`

Para um profile autenticado pelo IAM Identity Center:

```powershell
aws configure sso --profile cleiton
aws sso login --profile cleiton
aws sts get-caller-identity --profile cleiton
```

Credenciais não são armazenadas no código. A aplicação cria a sessão com `boto3.Session(profile_name="cleiton", region_name="us-east-1")` a partir dos valores definidos em `main.py`.

## Instalação e execução

```powershell
cd permission_set_audit
python -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python main.py
```

Edite no topo de `main.py`, antes de executar:

- `REQUIRED_CUSTOMER_MANAGED_POLICIES`;
- policies AWS/customer consideradas privilegiadas;
- condition keys e operadores negativos aceitos;
- pesos e faixas de risco;
- profile, região, saídas, threads, chunk e retry.

O padrão usa até 5 workers, chunks de 100 Permission Sets e 5 retries além da tentativa inicial, com backoff exponencial e jitter.

## Saídas

- `resultado.json`: dados extraídos, evidências, avaliações, risco e eventuais erros por Permission Set;
- `resultado.xlsx`: aba `Auditoria`, cabeçalho congelado, tabela com filtros e colunas dimensionadas.

Exemplo resumido do JSON:

```json
{
  "permission_set_name": "Administradores",
  "audit": {
    "required_customer_managed_policies": {
      "status": "Aderência parcial",
      "expected": ["PolicyPadrao1", "PolicyPadrao2"],
      "found": ["PolicyPadrao1"],
      "missing": ["PolicyPadrao2"]
    },
    "inline_policy_perimeter": {"status": "Deny parcial"},
    "privileged_access": {"is_privileged": true},
    "risk": {"score": 80, "classification": "Crítico"}
  }
}
```

## Lógica de auditoria

- **Aderência:** compara por nome as Customer Managed Policies anexadas com a lista obrigatória. Todas = `Aderente`; algumas = `Aderência parcial`; nenhuma = `Não Aderente`. Lista obrigatória vazia é aderente.
- **Perímetro:** percorre statements e normaliza campos IAM que podem ser string ou lista. Um Deny com `Action: *`, `Resource: *` e operador negativo aplicado a uma condition key configurada é `Deny amplo`. Outros Denies associados ao perímetro são `Deny parcial`. Sem correspondência, o status é `Nenhum Deny de perímetro`.
- **Privilégio:** procura nomes configurados de managed policies e Allow inline com `Action: *` e `Resource: *`.
- **Risco:** soma somente os pesos configurados e aplica as faixas em ordem decrescente. Cada parcela aparece em `factors`; o resumo registra as três dimensões avaliadas.

## Testes

```powershell
python -m unittest discover -s tests -v
```

Os testes não acessam a AWS.

## Limitações conhecidas

- A comparação de Customer Managed Policies é exata e por nome; o path é preservado como dado, mas não participa da aderência.
- A análise é estática: não expande variáveis IAM, SCPs, resource policies, assignments, permission boundaries ou a semântica completa de `IfExists`/conjuntos de valores.
- Acesso privilegiado é uma heurística configurável, não uma simulação de autorização efetiva.
- Se houver mais de uma instância visível, a primeira retornada pela API será usada e um aviso será registrado.

## Próximos passos

- incluir assignments por conta, grupo e usuário para medir exposição real;
- validar CIDRs/VPCs/VPCEs contra inventários autorizados;
- armazenar snapshots e produzir diff histórico;
- publicar métricas no CloudWatch/Security Hub e executar via EventBridge/Lambda;
- adicionar testes com Stubber do botocore para paginação, throttling e falhas parciais.
