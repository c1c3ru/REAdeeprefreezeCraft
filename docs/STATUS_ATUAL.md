# REAdeeprefreezeCraft — Status atualizado

> Documento gerado. Fonte de verdade: [tasks.json](progress/tasks.json). Para editar, altere o manifesto e rode python -m tools.rea_progress --write.

**Data de referência:** 2026-10-29

**Objetivo:** Reconstruir e validar 100% dos componentes e comportamentos identificáveis do Deep Freeze Standard 9.00.020.5760, com denominadores auditáveis para código, funções, CFG, interfaces, semântica e equivalência em Windows 7 SP1 x86/x64.

## Indicadores de entregas

- Concluídas: **9/17**.
- Prontas: **1**.
- Aguardando dependências: **4**.
- Bloqueadas explicitamente: **3**.

> Entregas concluídas são marcos do projeto, não percentuais de cobertura. O denominador global ainda não está fechado: ver docs/coverage/STATUS.md; somente uma dimensão integralmente comprovada poderá chegar a 100%.

## Backlog e estados

| ID | Entrega | Estado | Prioridade | Dependências | Issue |
|---|---|---|---|---|---|
| REA-001 | Inventariar o pacote e preservar proveniência | done | P0 | — | — |
| REA-002 | Mapear PE embutidos, importações e interfaces preliminares | done | P0 | REA-001 | — |
| REA-003 | Automatizar descoberta de thunks e calls x86 | done | P0 | REA-002 | — |
| REA-004 | Desmontar chamadas e construir CFGs delimitados | done | P0 | REA-003 | — |
| REA-005 | Rastrear a cadeia interprocedural e dados estáticos | done | P0 | REA-004 | — |
| REA-006 | Instituir plano, status verificável e ciclos de avanço | done | P0 | REA-005 | — |
| REA-007 | Cobrir todas as saídas e condições dos laços das duas funções | done | P0 | REA-006 | [#9](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/9) |
| REA-008 | Rastrear handles, buffers, tamanhos e retornos | done | P0 | REA-005 | [#10](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/10) |
| REA-009 | Localizar drivers reais e validar assinaturas | blocked | P0 | REA-002 | [#11](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/11) |
| REA-010 | Validar Windows 7 SP1 x86 em VM isolada | blocked | P1 | REA-009 | [#12](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/12) |
| REA-011 | Validar Windows 7 SP1 x64 em VM isolada | blocked | P1 | REA-009 | [#12](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/12) |
| REA-012 | Construir contratos e testes de equivalência observável | todo | P1 | REA-007, REA-008, REA-009 | [#13](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/13) |
| REA-013 | Certificar o escopo validado e registrar limites Windows 7 | todo | P1 | REA-010, REA-011, REA-012 | [#13](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/13) |
| REA-014 | Definir escopo completo e medidor auditável | done | P0 | REA-006 | — |
| REA-015 | Fechar inventário recursivo e identificar todo componente executável | todo | P0 | REA-014 | [#17](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/17) |
| REA-016 | Classificar todos os bytes executáveis e reconstruir funções/CFG | todo | P0 | REA-015 | [#18](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/18) |
| REA-017 | Certificar contratos, interfaces e equivalência comportamental integral | todo | P1 | REA-008, REA-009, REA-016, REA-010, REA-011 | [#19](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/19) |

## Próximo loop: tarefas prontas

Priorize P0; cada tarefa avança em um PR, com testes e evidências.

- **REA-015 (P0):** O gate de fechamento (tools/rea_recursive_inventory.evaluate_closure, docs/coverage/REA015_RECURSIVE_DISCOVERY.md Subciclo O) rodou contra a amostra pinada e relatou scope_closed=false com 324 itens nomeados em aberto (159 recursos sem formato identificado, 2 PEs empacotados sem código recuperado, 4 drivers em name_reference_only). Próximo passo imediato: resolver ou descartar individualmente os 159 recursos missing_unresolved. Em paralelo, capturar em laboratório autorizado Win7 SP1 o arquivo realmente aberto e buffers ReadFile; converter dumps privados com rea_private_capture_export, verificar hashes e correlator, obter pares pré/pós-XOR e avançar somente com evidência autenticada. UPX, drivers e equivalência continuam pendentes.

## Bloqueios e dependências abertas

- **REA-012** aguarda: REA-009.
- **REA-013** aguarda: REA-010, REA-011, REA-012.
- **REA-016** aguarda: REA-015.
- **REA-017** aguarda: REA-009, REA-016, REA-010, REA-011.
- **REA-009** bloqueada: Binários completos .sys e eventuais catálogos de assinatura não estão presentes no pacote ZIP visível; o overlay de 7.836.809 bytes e o conteúdo UPX ainda não foram classificados; exigir artefatos legítimos/VM para verificar SHA-256, arquitetura e assinatura por driver.
- **REA-010** bloqueada: Faltam VM Windows 7 SP1 x86 autorizada, snapshots e artefatos/assinaturas verificados.
- **REA-011** bloqueada: Faltam VM Windows 7 SP1 x64 autorizada, snapshots e artefatos/assinaturas verificados.

## Evidências e aceite por tarefa

### REA-001 — Inventariar o pacote e preservar proveniência

**Status:** done · **Etapa:** Fundação

- [x] Identificar o PE, hashes e restrições da análise estática
- [x] Documentar separação entre ZIP comercial e código próprio

Evidências:
- [tools/rea_inventory.py](../tools/rea_inventory.py)
- [docs/analyses/DeepFreeze_9.00.020.5760.md](../docs/analyses/DeepFreeze_9.00.020.5760.md)

### REA-002 — Mapear PE embutidos, importações e interfaces preliminares

**Status:** done · **Etapa:** Fundação

- [x] Catalogar recursos PE, imports e referências a drivers
- [x] Registrar limitações do empacotamento e strings

Evidências:
- [tools/rea_structural.py](../tools/rea_structural.py)
- [docs/analyses/STRUCTURAL_2026-10-28.md](../docs/analyses/STRUCTURAL_2026-10-28.md)
- [docs/INTERFACES_USER_KERNEL.md](../docs/INTERFACES_USER_KERNEL.md)

### REA-003 — Automatizar descoberta de thunks e calls x86

**Status:** done · **Etapa:** Fundação

- [x] Mapear candidatos E8/FF25 e seus endereços
- [x] Classificar constantes como hipóteses, não chamadas comprovadas

Evidências:
- [tools/rea_loop.py](../tools/rea_loop.py)
- [docs/analyses/LOOP_DEVICEIO_2026-10-28.md](../docs/analyses/LOOP_DEVICEIO_2026-10-28.md)

### REA-004 — Desmontar chamadas e construir CFGs delimitados

**Status:** done · **Etapa:** Fundação

- [x] Registrar RVA, bloco, arestas locais e dominadores
- [x] Diferenciar CFG local de cobertura de execução

Evidências:
- [tools/rea_cfg.py](../tools/rea_cfg.py)
- [tools/rea_function_cfg.py](../tools/rea_function_cfg.py)
- [docs/analyses/FUNCTION_CFG_2026-10-28.md](../docs/analyses/FUNCTION_CFG_2026-10-28.md)

### REA-005 — Rastrear a cadeia interprocedural e dados estáticos

**Status:** done · **Etapa:** Fundação

- [x] Documentar a cadeia tabela → função auxiliar → API
- [x] Manter identidade do dispositivo e efeitos como desconhecidos

Evidências:
- [tools/rea_contract_trace.py](../tools/rea_contract_trace.py)
- [docs/analyses/CONTRACT_CHAIN_2026-10-28.md](../docs/analyses/CONTRACT_CHAIN_2026-10-28.md)
- [docs/contracts/cycle6_findings.json](../docs/contracts/cycle6_findings.json)

### REA-006 — Instituir plano, status verificável e ciclos de avanço

**Status:** done · **Etapa:** Governança

- [x] Registrar metas, aceite, dependências, riscos e evidências
- [x] Executar validação automática do status no CI

Evidências:
- [docs/PLANO_DE_ACAO.md](../docs/PLANO_DE_ACAO.md)
- [docs/STATUS_ATUAL.md](../docs/STATUS_ATUAL.md)
- [docs/progress/tasks.json](../docs/progress/tasks.json)
- [tools/rea_progress.py](../tools/rea_progress.py)
- [tests/test_rea_progress.py](../tests/test_rea_progress.py)

### REA-007 — Cobrir todas as saídas e condições dos laços das duas funções

**Status:** done · **Etapa:** Reconstrução

- [x] Inventariar ramos condicionais e saídas por endereço
- [x] Ter teste sintético para saídas antecipadas, saltos não resolvidos e limites
- [x] Atualizar contratos sem afirmar CFG global completo

Evidências:
- [tools/rea_path_coverage.py](../tools/rea_path_coverage.py)
- [tests/test_rea_path_coverage.py](../tests/test_rea_path_coverage.py)
- [docs/contracts/rea007_exit_paths.json](../docs/contracts/rea007_exit_paths.json)
- [docs/analyses/REA_007_BRANCH_EXITS.md](../docs/analyses/REA_007_BRANCH_EXITS.md)

### REA-008 — Rastrear handles, buffers, tamanhos e retornos

**Status:** done · **Etapa:** Reconstrução

- [x] Rastrear proveniência dos argumentos de CreateFileA/DeviceIoControl/CloseHandle
- [x] Criar relatório JSON de proveniência com incerteza e testes

Evidências:
- [tools/rea_ioctl_contract.py](../tools/rea_ioctl_contract.py)
- [tests/test_rea_ioctl_contract.py](../tests/test_rea_ioctl_contract.py)
- [docs/contracts/rea008_buffer_provenance.json](../docs/contracts/rea008_buffer_provenance.json)
- [docs/analyses/REA008_ARGUMENT_PROVENANCE.md](../docs/analyses/REA008_ARGUMENT_PROVENANCE.md)

### REA-009 — Localizar drivers reais e validar assinaturas

**Status:** blocked · **Etapa:** Reconstrução

- [ ] Separar referências textuais de drivers efetivamente encontrados
- [ ] Registrar SHA-256, arquitetura e verificação de assinatura de cada artefato

Evidências:
- [tools/rea_driver_evidence.py](../tools/rea_driver_evidence.py)
- [tests/test_rea_driver_evidence.py](../tests/test_rea_driver_evidence.py)
- [docs/coverage/REA009_DRIVER_PROVENANCE.md](../docs/coverage/REA009_DRIVER_PROVENANCE.md)
- [docs/coverage/rea009_checkpoint.json](../docs/coverage/rea009_checkpoint.json)
- [docs/acceleration/ENGINEERING_LOOP_PARALLEL_2026-10-29.md](../docs/acceleration/ENGINEERING_LOOP_PARALLEL_2026-10-29.md)
- [tools/rea_windows7_lab.py](../tools/rea_windows7_lab.py)
- [tests/test_rea_windows7_lab.py](../tests/test_rea_windows7_lab.py)
- [docs/coverage/windows7_lab_manifest.json](../docs/coverage/windows7_lab_manifest.json)
- [docs/coverage/WINDOWS7_LAB_STATUS.md](../docs/coverage/WINDOWS7_LAB_STATUS.md)

### REA-010 — Validar Windows 7 SP1 x86 em VM isolada

**Status:** blocked · **Etapa:** Laboratório

- [ ] Documentar VM, patches, driver, instalação, boot, remoção e falhas
- [ ] Anexar resultados verificáveis e snapshots da arquitetura x86

Evidências:
- [tools/rea_windows7_lab.py](../tools/rea_windows7_lab.py)
- [tests/test_rea_windows7_lab.py](../tests/test_rea_windows7_lab.py)
- [docs/coverage/windows7_lab_manifest.json](../docs/coverage/windows7_lab_manifest.json)
- [docs/coverage/WINDOWS7_LAB_STATUS.md](../docs/coverage/WINDOWS7_LAB_STATUS.md)

### REA-011 — Validar Windows 7 SP1 x64 em VM isolada

**Status:** blocked · **Etapa:** Laboratório

- [ ] Documentar VM, patches, driver, instalação, boot, remoção e falhas
- [ ] Anexar resultados verificáveis e snapshots da arquitetura x64

Evidências:
- [tools/rea_windows7_lab.py](../tools/rea_windows7_lab.py)
- [tests/test_rea_windows7_lab.py](../tests/test_rea_windows7_lab.py)
- [docs/coverage/windows7_lab_manifest.json](../docs/coverage/windows7_lab_manifest.json)
- [docs/coverage/WINDOWS7_LAB_STATUS.md](../docs/coverage/WINDOWS7_LAB_STATUS.md)

### REA-012 — Construir contratos e testes de equivalência observável

**Status:** todo · **Etapa:** Semântica

- [ ] Descrever entradas, saídas, buffers e efeitos por rotina sem inventar lacunas
- [ ] Criar casos positivos, negativos e limites de confiança

Evidências:
- [tools/rea_contract_matrix.py](../tools/rea_contract_matrix.py)
- [tests/test_rea_contract_matrix.py](../tests/test_rea_contract_matrix.py)
- [docs/contracts/rea012_contract_matrix.json](../docs/contracts/rea012_contract_matrix.json)
- [docs/analyses/REA012_CONTRACT_MATRIX.md](../docs/analyses/REA012_CONTRACT_MATRIX.md)

### REA-013 — Certificar o escopo validado e registrar limites Windows 7

**Status:** todo · **Etapa:** Entrega

- [ ] Exigir evidências independentes x86 e x64
- [ ] Publicar aprovação/reprovação ou não verificado por contrato, com rastreabilidade
- [ ] Cumprir as cinco regras explícitas de CERTIFICATION_POLICY.md: contrato rastreável sem funções omitidas, matriz de cenários positivo/negativo/falha/estado, evidência sintética e de VM Windows 7 nunca uma pela outra, zero funções 'unknown' remanescentes para declarar certificado, e gate automático que falha a execução se houver cópia de código proprietário ou bypass/evasão de proteção declarados

Evidências:
- [tools/rea_certification.py](../tools/rea_certification.py)
- [tests/test_rea_certification.py](../tests/test_rea_certification.py)
- [docs/certification/claims.json](../docs/certification/claims.json)
- [docs/certification/STATUS.md](../docs/certification/STATUS.md)
- [docs/certification/CERTIFICATION_POLICY.md](../docs/certification/CERTIFICATION_POLICY.md)

### REA-014 — Definir escopo completo e medidor auditável

**Status:** done · **Etapa:** Cobertura integral

- [x] Classificar executáveis conhecidos e referências não recuperadas sem inventar binários
- [x] Implementar métricas parciais com denominador explícito e bloqueio de falso 100%
- [x] Adicionar verificação do manifesto e documento ao CI

Evidências:
- [tools/rea_coverage.py](../tools/rea_coverage.py)
- [tests/test_rea_coverage.py](../tests/test_rea_coverage.py)
- [docs/coverage/scope.json](../docs/coverage/scope.json)
- [docs/coverage/STATUS.md](../docs/coverage/STATUS.md)

### REA-015 — Fechar inventário recursivo e identificar todo componente executável

**Status:** todo · **Etapa:** Cobertura integral

- [ ] Inventariar todos os recursos executáveis e dependências com hashes e origem
- [ ] Separar binários confirmados de nomes/strings e fechar pendências de empacotamento

Evidências:
- [tools/rea_recursive_inventory.py](../tools/rea_recursive_inventory.py)
- [tests/test_rea_recursive_inventory.py](../tests/test_rea_recursive_inventory.py)
- [docs/coverage/REA015_RECURSIVE_DISCOVERY.md](../docs/coverage/REA015_RECURSIVE_DISCOVERY.md)
- [docs/coverage/rea015_checkpoint.json](../docs/coverage/rea015_checkpoint.json)
- [tools/rea_embedded_pe_candidates.py](../tools/rea_embedded_pe_candidates.py)
- [tests/test_rea_embedded_pe_candidates.py](../tests/test_rea_embedded_pe_candidates.py)
- [tools/rea_upx_surface.py](../tools/rea_upx_surface.py)
- [tests/test_rea_upx_surface.py](../tests/test_rea_upx_surface.py)
- [docs/coverage/UPX_SURFACE_2026-10-28.md](../docs/coverage/UPX_SURFACE_2026-10-28.md)
- [docs/coverage/upx_surface_checkpoint.json](../docs/coverage/upx_surface_checkpoint.json)
- [tools/rea_overlay_inventory.py](../tools/rea_overlay_inventory.py)
- [tests/test_rea_overlay_inventory.py](../tests/test_rea_overlay_inventory.py)
- [docs/coverage/REA015_OVERLAY_FRAME_2026-10-29.md](../docs/coverage/REA015_OVERLAY_FRAME_2026-10-29.md)
- [docs/coverage/rea015_overlay_checkpoint.json](../docs/coverage/rea015_overlay_checkpoint.json)
- [tools/rea_overlay_codec_probe.py](../tools/rea_overlay_codec_probe.py)
- [tests/test_rea_overlay_codec_probe.py](../tests/test_rea_overlay_codec_probe.py)
- [tools/rea_overlay_reader_trace.py](../tools/rea_overlay_reader_trace.py)
- [tests/test_rea_overlay_reader_trace.py](../tests/test_rea_overlay_reader_trace.py)
- [docs/coverage/REA015_READER_TRACE_2026-10-29.md](../docs/coverage/REA015_READER_TRACE_2026-10-29.md)
- [docs/coverage/rea015_reader_checkpoint.json](../docs/coverage/rea015_reader_checkpoint.json)
- [tools/rea_overlay_handle_flow.py](../tools/rea_overlay_handle_flow.py)
- [tests/test_rea_overlay_handle_flow.py](../tests/test_rea_overlay_handle_flow.py)
- [docs/coverage/REA015_HANDLE_FLOW_2026-10-29.md](../docs/coverage/REA015_HANDLE_FLOW_2026-10-29.md)
- [docs/coverage/rea015_handle_flow_checkpoint.json](../docs/coverage/rea015_handle_flow_checkpoint.json)
- [tools/rea_transform_state.py](../tools/rea_transform_state.py)
- [tests/test_rea_transform_state.py](../tests/test_rea_transform_state.py)
- [docs/coverage/REA015_TRANSFORM_STATE_2026-10-29.md](../docs/coverage/REA015_TRANSFORM_STATE_2026-10-29.md)
- [docs/coverage/rea015_transform_state_checkpoint.json](../docs/coverage/rea015_transform_state_checkpoint.json)
- [tools/rea_key_input_provenance.py](../tools/rea_key_input_provenance.py)
- [tests/test_rea_key_input_provenance.py](../tests/test_rea_key_input_provenance.py)
- [docs/coverage/REA015_KEY_INPUT_2026-10-29.md](../docs/coverage/REA015_KEY_INPUT_2026-10-29.md)
- [docs/coverage/rea015_key_input_checkpoint.json](../docs/coverage/rea015_key_input_checkpoint.json)
- [tools/rea_constructor_xrefs.py](../tools/rea_constructor_xrefs.py)
- [tests/test_rea_constructor_xrefs.py](../tests/test_rea_constructor_xrefs.py)
- [docs/coverage/REA015_DIRECT_CALLERS_2026-10-29.md](../docs/coverage/REA015_DIRECT_CALLERS_2026-10-29.md)
- [docs/coverage/rea015_direct_callers_checkpoint.json](../docs/coverage/rea015_direct_callers_checkpoint.json)
- [tools/rea_path_indirect_scope.py](../tools/rea_path_indirect_scope.py)
- [tests/test_rea_path_indirect_scope.py](../tests/test_rea_path_indirect_scope.py)
- [docs/coverage/REA015_PATH_INDIRECT_2026-10-29.md](../docs/coverage/REA015_PATH_INDIRECT_2026-10-29.md)
- [docs/coverage/rea015_path_indirect_checkpoint.json](../docs/coverage/rea015_path_indirect_checkpoint.json)
- [tools/rea_runtime_file_correlation.py](../tools/rea_runtime_file_correlation.py)
- [tests/test_rea_runtime_file_correlation.py](../tests/test_rea_runtime_file_correlation.py)
- [docs/coverage/REA015_RUNTIME_CAPTURE_PLAN_2026-10-29.md](../docs/coverage/REA015_RUNTIME_CAPTURE_PLAN_2026-10-29.md)
- [docs/coverage/rea015_runtime_capture_checkpoint.json](../docs/coverage/rea015_runtime_capture_checkpoint.json)
- [tools/rea_parallel_batch.py](../tools/rea_parallel_batch.py)
- [tests/test_rea_parallel_batch.py](../tests/test_rea_parallel_batch.py)
- [docs/acceleration/ENGINEERING_LOOP_PARALLEL_2026-10-29.md](../docs/acceleration/ENGINEERING_LOOP_PARALLEL_2026-10-29.md)
- [tools/rea_observation_planner.py](../tools/rea_observation_planner.py)
- [tests/test_rea_observation_planner.py](../tests/test_rea_observation_planner.py)
- [docs/coverage/REA015_OBSERVATION_PLAN_2026-10-30.md](../docs/coverage/REA015_OBSERVATION_PLAN_2026-10-30.md)
- [tools/rea_xor_differential.py](../tools/rea_xor_differential.py)
- [tests/test_rea_xor_differential.py](../tests/test_rea_xor_differential.py)
- [docs/coverage/REA015_XOR_DIFFERENTIAL_2026-10-30.md](../docs/coverage/REA015_XOR_DIFFERENTIAL_2026-10-30.md)
- [tools/rea_capture_evidence_intake.py](../tools/rea_capture_evidence_intake.py)
- [tests/test_rea_capture_evidence_intake.py](../tests/test_rea_capture_evidence_intake.py)
- [tools/rea_output_structure.py](../tools/rea_output_structure.py)
- [tests/test_rea_output_structure.py](../tests/test_rea_output_structure.py)
- [docs/coverage/REA015_RUNTIME_OUTPUT_EVIDENCE_2026-10-30.md](../docs/coverage/REA015_RUNTIME_OUTPUT_EVIDENCE_2026-10-30.md)
- [tools/rea_private_capture_export.py](../tools/rea_private_capture_export.py)
- [tests/test_rea_private_capture_export.py](../tests/test_rea_private_capture_export.py)
- [docs/coverage/REA015_FIRST_REAL_CAPTURE_EXPORT_2026-10-30.md](../docs/coverage/REA015_FIRST_REAL_CAPTURE_EXPORT_2026-10-30.md)
- [docs/coverage/REA015_V_TSILANG_TRANSLATION_DATA.md](../docs/coverage/REA015_V_TSILANG_TRANSLATION_DATA.md)

### REA-016 — Classificar todos os bytes executáveis e reconstruir funções/CFG

**Status:** todo · **Etapa:** Cobertura integral

- [ ] Fechar denominadores executáveis de cada PE e arquitetura
- [ ] Classificar código/dados/desconhecidos e resolver funções, desvios e chamadas
- [ ] Manter intervalos sem sobreposição e testes de regressão

Evidências:
- [docs/analyses/FUNCTION_CFG_2026-12-23.md](../docs/analyses/FUNCTION_CFG_2026-12-23.md)
- [docs/contracts/rea016_function3.json](../docs/contracts/rea016_function3.json)

### REA-017 — Certificar contratos, interfaces e equivalência comportamental integral

**Status:** todo · **Etapa:** Cobertura integral

- [ ] Cada função/integração tem contrato e evidência ou pendência explícita
- [ ] Comparar comportamento observável em ambos Windows 7 SP1 x86/x64
- [ ] Nunca emitir 100% sem validação e denominador global completos
- [ ] Cada contrato referenciado segue o esquema rea-function-contract-v1 de CERTIFICATION_POLICY.md (toda função documentada com evidência ou marcada unknown, nunca omitida) e cada recibo traz a matriz de cenários positivo/negativo/falha/estado

## Engenharia de loop: protocolo de conclusão

1. **Descoberta:** escolher a próxima tarefa pronta e identificar lacunas.
2. **Reconstrução:** produzir evidências com hash, RVA, condições e incertezas.
3. **Teste:** escrever fixtures sintéticas, executar CI Python 3.8/3.12.
4. **Revisão:** abrir PR, registrar resultados e revisar critérios.
5. **Checkpoint:** atualizar tasks.json e regenerar este documento.
6. **Nova iteração:** selecionar a próxima tarefa pronta; não fechar bloqueios sem teste.

**Importante:** estes controles validam evidências documentais e testes de código próprio, não equivalência semântica, assinaturas ou Windows 7.
