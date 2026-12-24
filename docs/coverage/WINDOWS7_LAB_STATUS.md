# REA-010/REA-011 — lab de validação Windows 7 SP1 (gate aplicado por código)

**Referência:** 2026-12-24

Gerado por `tools/rea_windows7_lab.py`. Complementa, sem substituir, [WINDOWS7_LAB.md](../WINDOWS7_LAB.md) e [WINDOWS7_VALIDATION_RECORD.md](../WINDOWS7_VALIDATION_RECORD.md). CI Linux/Python verde NUNCA comprova comportamento de driver em Windows 7.

## Pré-requisitos por arquitetura

| Arquitetura | VM | snapshot_id + authorized_operator | Algum item já executado |
|---|---|---|---|
| x86 | pendente-x86 | faltando | não |
| x64 | pendente-x64 | faltando | não |

## Checklist

| Arquitetura | Verificação | Status |
|---|---|---|
| x86 | signature_validation | bloqueado |
| x86 | installation | bloqueado |
| x86 | boot | bloqueado |
| x86 | removal | bloqueado |
| x86 | failure_handling | bloqueado |
| x64 | signature_validation | bloqueado |
| x64 | installation | bloqueado |
| x64 | boot | bloqueado |
| x64 | removal | bloqueado |
| x64 | failure_handling | bloqueado |

## Regras aplicadas por código

1. Sem `snapshot_id` e `authorized_operator`, nenhum item sai de `bloqueado`/`não testado`.
2. Vocabulário de status restrito a aprovado/reprovado/bloqueado/não testado, com evidência obrigatória fora desses dois últimos.
3. Transições Frozen/Thawed só são registradas com `authorized: true` e `safe: true` explícitos.
4. A mesma referência de evidência não pode valer para x86 e x64.
5. Evidência `ci_linux_python` nunca sustenta aprovado/reprovado; serve apenas para não testado/bloqueado.

Validar: python -m tools.rea_windows7_lab --check
Regerar este arquivo: python -m tools.rea_windows7_lab --write
