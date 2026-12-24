# REA-012 — Matriz de contratos e cenários de equivalência observável

**Referência:** 2026-12-24
**Amostra:** Faronics_DFS/DFStd.exe (dentro de userfreezer.zip), SHA-256 `2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b`.

**Objetivo:** Documentar contratos verificáveis — pré-condições, entradas, saídas e efeitos de memória/estado — para as duas rotinas delimitadas nos ciclos REA-007/REA-008 (CALLER_LOOP e HELPER_ATTEMPT), com cenários positivos, negativos, de falha/estado e dependentes de laboratório Windows 7 SP1 x86/x64, e um controle de código que impede declarar equivalência ou compatibilidade sem evidência de validação independente real.

**Status de validação:** **AINDA NÃO VALIDADO**.

Nenhuma evidência de validação independente foi registrada; o controle em `tools/rea_contract_matrix.py` recusa `equivalent`/`compatible` nesse estado, portanto `validation_status` permanece `not_yet_validated`.

## CALLER_LOOP (`0x00438AC0..0x00438B48`, fim exclusivo)

Laço externo de tentativa sobre até 8 códigos candidatos de dwIoControlCode copiados de uma tabela estática; chama HELPER_ATTEMPT uma vez por candidato e para na primeira tentativa que, além de sucesso do helper, também satisfaça o critério de conteúdo da própria chamadora.

### Pré-condições

- A amostra do PE está fixada pelo SHA-256 2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b; este contrato aplica-se somente a essa versão exata. (docs/analyses/REA_007_BRANCH_EXITS.md#L5)
- Existe uma tabela de 8 DWORDs little-endian com códigos candidatos de dwIoControlCode na VA 0x0094AF54, copiada para um buffer local de pilha via rep movs antes do laço começar. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L32)

### Entradas

- Entrada implícita: a tabela de 8 códigos de IOCTL candidatos em 0x0094AF54 (nenhum parâmetro explícito de função no nível da chamadora foi confirmado nesta janela de desmontagem delimitada). (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L32)
- A evidência da condição do primeiro desvio em 0x00438B13 é um produtor de flags não confirmado fora desta janela; os demais predicados dos desvios são instruções cmp/test confirmadas dentro da janela. (docs/analyses/REA_007_BRANCH_EXITS.md#L22)

### Saídas

- Retorna 1 somente quando, para algum código candidato, HELPER_ATTEMPT reporta sucesso E a chamadora observa bytesReturned==4 com o DWORD resultante lido como não assinado e positivo; essa verificação de conteúdo é feita pela chamadora, não pelo helper. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L32)
- Retorna 0 quando os 8 códigos candidatos são esgotados sem satisfazer o critério de conteúdo da chamadora, inclusive quando o IOCTL teve sucesso nominal mas seu conteúdo não qualificou; nesse caso a chamadora não tenta os códigos restantes. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L32)

### Efeitos de memória/estado

- Copia 8 DWORDs da tabela estática em 0x0094AF54 para um array local de pilha via rep movs antes de iterar. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L32)
- Não mantém handle de arquivo próprio; o ciclo de vida de CreateFileA/CloseHandle é inteiramente local a HELPER_ATTEMPT, chamado uma vez por código candidato. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L28)
- Contém um retrocesso de laço (0x00438B33 jb -> 0x00438AF3) classificado como candidato a back-edge para tentar a próxima entrada da tabela; sai por retorno explícito em 0x00438B47. (docs/analyses/REA_007_BRANCH_EXITS.md#L15)

### Cenários

| ID | Categoria | Status | Laboratório Win7? | Descrição | Evidência |
|---|---|---|---|---|---|
| CALLER_LOOP-POS-01 | positivo | observado estaticamente | não | Algum código candidato (de 8) produz um sucesso do helper cujo bytesReturned é igual a 4 e cujo conteúdo DWORD é um valor não assinado positivo; o laço para imediatamente nesse código e a chamadora retorna 1. | docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L32 |
| CALLER_LOOP-NEG-01 | negativo | observado estaticamente | não | Os 8 códigos candidatos são tentados (retrocesso de laço tomado repetidamente) e nenhum satisfaz o critério bytesReturned==4-e-DWORD-positivo da chamadora; a chamadora retorna 0 após esgotar a tabela. | docs/analyses/REA_007_BRANCH_EXITS.md#L15; docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L32 |
| CALLER_LOOP-FAIL-01 | falha/estado | observado estaticamente | não | O próprio HELPER_ATTEMPT falha para um dado código (handle inválido, falha de GetSystemDirectoryA ou DeviceIoControl com EAX==0); a chamadora trata isso como 'sem sucesso para este código' e segue para o próximo candidato sem lançar exceção nem corromper o estado do laço. | docs/analyses/REA_007_BRANCH_EXITS.md#L20-L25 |
| CALLER_LOOP-WIN7-01 | laboratório Windows 7 | bloqueado | sim | Se o fluxo de controle deste laço, a ordem dos candidatos e a condição de parada se comportam de forma idêntica em um sistema Windows 7 SP1 x86/x64 real contra o driver real da Faronics (versus a desmontagem estática fixada) permanece não verificado. | docs/coverage/REA009_DRIVER_PROVENANCE.md#L9; docs/analyses/REA_007_BRANCH_EXITS.md#L60 |
  - **Bloqueio (CALLER_LOOP-WIN7-01):** A REA-009 recuperou zero arquivos de driver reais no escopo investigado; a execução de laboratório Windows 7 SP1 x86/x64 (REA-010/REA-011) ainda não ocorreu.

## HELPER_ATTEMPT (`0x00438B48..0x00438C41`, fim exclusivo)

Tenta um código de IOCTL: resolve um caminho de dispositivo via GetSystemDirectoryA, abre-o com CreateFileA, emite uma chamada DeviceIoControl com lpInBuffer=NULL, e sempre fecha qualquer handle válido antes de retornar.

### Pré-condições

- A janela do helper vai da VA 0x00438B48 até 0x00438C41 (fim exclusivo), com 5 desvios condicionais e retorno explícito em 0x00438C40. (docs/analyses/REA_007_BRANCH_EXITS.md#L16)
- O helper recebe exatamente 4 argumentos de pilha da chamadora: [EBP+0x8] dwIoControlCode, [EBP+0xC] lpOutBuffer, [EBP+0x10] nOutBufferSize, [EBP+0x14] lpBytesReturned. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L13-L20)

### Entradas

- dwIoControlCode é repassado sem alteração do argumento [EBP+0x8] da chamadora, por sua vez originado da entrada da tabela candidata em [EDI]. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L14)
- lpOutBuffer é repassado do argumento [EBP+0xC] da chamadora, que no ponto de chamada é o DWORD local da chamadora em [EBP-0x4C]. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L17)
- nOutBufferSize é repassado do argumento [EBP+0x10] da chamadora, um literal 4 no ponto de chamada. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L18)
- lpBytesReturned é repassado do argumento [EBP+0x14] da chamadora, o DWORD local da chamadora em [EBP-0x48]. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L19)
- lpInBuffer é sempre o literal NULL e nInBufferSize é sempre o literal 0 nesta chamada; não são controlados pela chamadora. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L15)

### Saídas

- Retorna 1 (EAX) somente quando o próprio resultado Win32 da chamada DeviceIoControl (seu EAX) é diferente de zero para o código tentado. Este é o critério de sucesso do próprio helper e é distinto — e não verifica por si só — a regra de conteúdo bytesReturned==4-e-DWORD-positivo, avaliada apenas pela chamadora após o retorno do helper. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L30)
- Retorna 0 quando GetSystemDirectoryA falha (retorno zero), quando CreateFileA produz INVALID_HANDLE_VALUE, ou quando o próprio EAX de DeviceIoControl é zero. (docs/analyses/REA_007_BRANCH_EXITS.md#L33-L35)

### Efeitos de memória/estado

- Abre um caminho de dispositivo relativo ao diretório de sistema com CreateFileA: acesso desejado 0, compartilhamento 0, sem atributos de segurança, disposição OPEN_EXISTING, atributos 0x80, sem arquivo modelo. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L28)
- Sempre chama CloseHandle sobre um handle previamente válido em 0x00438C19 independentemente do resultado de DeviceIoControl; nunca chama CloseHandle sobre um INVALID_HANDLE_VALUE. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L30)
- Escreve nos buffers pertencentes à chamadora em [EBP-0x4C] (buffer de saída) e [EBP-0x48] (bytes retornados) apenas conforme o SO os preenche durante a chamada DeviceIoControl; a interpretação desse conteúdo é responsabilidade da chamadora, não do helper. (docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L22)

### Cenários

| ID | Categoria | Status | Laboratório Win7? | Descrição | Evidência |
|---|---|---|---|---|---|
| HELPER_ATTEMPT-POS-01 | positivo | observado estaticamente | não | GetSystemDirectoryA tem sucesso, CreateFileA retorna um handle válido, e o próprio EAX de DeviceIoControl é diferente de zero para o código dado; o helper retorna 1 e ainda assim chama CloseHandle sobre o handle válido. | docs/analyses/REA_007_BRANCH_EXITS.md#L35; docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L30 |
| HELPER_ATTEMPT-NEG-01 | negativo | observado estaticamente | não | CreateFileA retorna um handle válido mas o próprio EAX de DeviceIoControl é zero (a chamada IOCTL falhou no nível Win32); o helper retorna 0 e ainda assim chama CloseHandle. | docs/analyses/REA_007_BRANCH_EXITS.md#L35; docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L30 |
| HELPER_ATTEMPT-FAIL-01 | falha/estado | observado estaticamente | não | CreateFileA retorna INVALID_HANDLE_VALUE (0xFFFFFFFF); o helper pula DeviceIoControl inteiramente para este código e não chama CloseHandle sobre o handle inválido. | docs/analyses/REA_007_BRANCH_EXITS.md#L34; docs/analyses/REA008_ARGUMENT_PROVENANCE.md#L28 |
| HELPER_ATTEMPT-WIN7-01 | laboratório Windows 7 | bloqueado | sim | Se CreateFileA/DeviceIoControl/CloseHandle contra o driver real da Faronics têm sucesso ou falham de forma idêntica ao modelo estático em Windows 7 SP1 x86 e x64 permanece não verificado. | docs/coverage/REA009_DRIVER_PROVENANCE.md#L9; docs/coverage/REA009_DRIVER_PROVENANCE.md#L3 |
  - **Bloqueio (HELPER_ATTEMPT-WIN7-01):** Nenhum arquivo .sys de driver foi recuperado (a busca de escopo da REA-009 encontrou zero), e nenhuma VM de laboratório Windows 7 SP1 x86/x64 foi executada (REA-010/REA-011 bloqueadas pela REA-009).

## Evidência adjacente fora de escopo

| Caminho | Motivo da exclusão |
|---|---|
| docs/coverage/REA015_HANDLE_FLOW_2026-10-29.md | Documenta fluxo de handle do leitor de overlay; região de código diferente das rotinas CALLER_LOOP/HELPER_ATTEMPT de IOCTL contratadas aqui. |
| docs/coverage/REA015_TRANSFORM_STATE_2026-10-29.md | Documenta estado de transformação do leitor de overlay; região de código diferente das duas rotinas de IOCTL desta matriz. |
| docs/coverage/REA015_KEY_INPUT_2026-10-29.md | Documenta proveniência de entrada de chave do leitor de overlay; região de código diferente das duas rotinas de IOCTL desta matriz. |

## Notas de clean-room

Qualquer reimplementação independente (clean-room) futura só pode se basear em comportamento genuinamente compreendido e lastreado por evidência citada nesta matriz; nenhum código proprietário, nenhuma reprodução de código decompilado além de citação textual, e nenhum mecanismo de bypass/evasão de proteção é permitido em qualquer etapa.

## Desconhecidos e bloqueios globais

- A REA-009 recuperou zero arquivos de driver reais; identidade do driver, cadeia de assinatura e comportamento de carregamento permanecem não verificados.
- Nenhuma execução de laboratório Windows 7 SP1 x86/x64 ocorreu (REA-010/REA-011 bloqueadas pela REA-009).
- Nenhuma chamada DeviceIoControl real foi emitida; todas as cláusulas deste contrato derivam de desmontagem estática offline da amostra fixada por SHA-256.
- Esta matriz não estabelece equivalência ou compatibilidade semântica/comportamental; validation_status permanece not_yet_validated até que independent_validation_evidence seja preenchido com artefatos reais e citáveis.

## Regra de conclusão

Nunca declarar `validation_status` como `equivalent` ou `compatible` sem `independent_validation_evidence` não vazio e citando artefatos reais; o validador (`tools/rea_contract_matrix.py`) recusa essa combinação. Cenários dependentes de laboratório Windows 7 SP1 x86/x64 nunca podem ser marcados `observed_static`.

Regenerar: python -m tools.rea_contract_matrix --write
Validar: python -m tools.rea_contract_matrix --check
