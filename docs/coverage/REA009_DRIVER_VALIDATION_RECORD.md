# REA-009 — Ficha de proveniência e assinatura de driver

**Estado:** modelo de registro, não há resultados novos. Referências: [issue #11](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/11), [checkpoint de proveniência](REA009_DRIVER_PROVENANCE.md) e [registro do laboratório](../WINDOWS7_VALIDATION_RECORD.md).

Preencher uma ficha por artefato de origem legítima e arquitetura. Não publicar os próprios binários, catálogos comerciais, credenciais ou outros dados sensíveis. O registro destina-se exclusivamente a validação de procedência e assinatura, sem alterar proteção ou licenciamento.

## Identidade e proveniência

| Campo | Valor |
|---|---|
| ID do registro e data de coleta | Pendente |
| Nome e versão do arquivo | Pendente |
| Fabricante e versão do produto | Pendente |
| Origem autorizada e referência privada da evidência | Pendente |
| Arquitetura do arquivo (x86/x64/outra/desconhecida) | Pendente |
| SHA-256 do arquivo efetivamente verificado | Pendente |
| SHA-256 do catálogo correspondente, quando aplicável | Pendente |

## Verificação de confiança

| Campo | Valor |
|---|---|
| Tipo de assinatura (embutida/catálogo/ausente/desconhecida) | Pendente |
| Ferramenta oficial usada e versão | Pendente |
| Ambiente e arquitetura da verificação | Pendente |
| Resultado da verificação da integridade | Não testado |
| Resultado da cadeia de confiança e carimbo temporal | Não testado |
| Resultado da política de assinatura de driver no Windows alvo | Não testado |
| Referência privada do relatório de verificação | Pendente |
| Responsável e revisor independente | Pendente |

## Classificação e critérios de aceite

- `referência textual`: nome observado sem arquivo verificável; não comprova a existência do driver.
- `arquivo observado`: arquivo legítimo disponível com identidade, origem, hash e arquitetura registrados; não implica assinatura válida.
- `assinatura verificada`: resultado oficial de confiança documentado e vinculado ao hash do arquivo e, quando aplicável, ao catálogo.
- `não testado` ou `bloqueado`: declarar informação faltante; não tratar como sucesso.

Uma assinatura verificada em um ambiente não substitui resultados específicos de outra arquitetura ou comprovação de compatibilidade. Consolidar e revisar as fichas antes de propor o encerramento da issue #11. Não alterar o manifesto de certificação com base neste modelo vazio.
