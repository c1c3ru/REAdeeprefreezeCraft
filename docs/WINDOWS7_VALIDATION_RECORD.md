# Registro de validação autorizada — REA-010/011

Complemento de [WINDOWS7_LAB.md](WINDOWS7_LAB.md) e da issue [#12](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/12). Modelo vazio: não representa resultado, execução ou certificado. O laboratório deve estar isolado, licenciado, sem dados de produção, com recuperação por snapshot e procedimentos oficiais de instalação e remoção.

## Identificação (preencher uma cópia por arquitetura)

| Campo | Valor |
|---|---|
| ID do ensaio | Pendente |
| Arquitetura | x86 ou x64 (apenas uma) |
| SO, build e atualizações | Pendente |
| Versão do software e origem autorizada | Pendente |
| Hash da mídia de instalação (SHA-256) | Pendente |
| Snapshot inicial e data/hora | Pendente |
| Operador autorizado | Pendente |
| Revisor independente | Pendente |
| Referência privada das evidências sanitizadas | Pendente |

## Critérios e registro

| Verificação | Resultado | Evidência sanitizada |
|---|---|---|
| Pré-condições do laboratório e recuperação | Não testado | — |
| Proveniência e validação da assinatura por mecanismo oficial | Não testado | — |
| Instalação por procedimento suportado | Não testado | — |
| Inicialização normal do sistema | Não testado | — |
| Comportamento documentado das opções autorizadas do produto | Não testado | — |
| Recuperação e integridade em cenários de falha autorizados | Não testado | — |
| Remoção pelo procedimento suportado e boot normal | Não testado | — |

Resultados permitidos: aprovado, reprovado, bloqueado, não testado. Para reprovação, registrar sintoma, impacto e evidência. Para bloqueio, registrar pré-requisito faltante. Interromper o ensaio se a proveniência ou a assinatura não puderem ser validadas, se houver dados reais ou se a recuperação não estiver assegurada.

## Consolidação

| Arquitetura | Status | Referência de registro | Revisão |
|---|---|---|---|
| x86 | Não testado | Pendente | Pendente |
| x64 | Não testado | Pendente | Pendente |

Não reutilizar evidências entre arquiteturas. Não publicar imagens de discos, chaves, binários proprietários nem conteúdo de memória. Não marcar a issue #12 como concluída até o cumprimento dos critérios existentes e a revisão independente. Este modelo não altera o manifesto de cobertura ou de certificação.

## Versão aplicada por código

Este modelo continua sendo o template vazio para preenchimento humano. A
versão que recusa dados inválidos — snapshot/operador ausentes, reuso de
evidência entre x86/x64, transição Frozen/Thawed sem `authorized`+`safe`
explícitos, e evidência de CI Linux/Python sustentando "aprovado" — é
`tools/rea_windows7_lab.py` (testes em `tests/test_rea_windows7_lab.py`,
manifesto atual em `docs/coverage/windows7_lab_manifest.json`, relatório
gerado em `docs/coverage/WINDOWS7_LAB_STATUS.md`). Enquanto não houver
driver `.sys` recuperado (REA-009) e acesso a VM Windows 7 licenciada, o
manifesto real permanece com todos os itens em "bloqueado".
