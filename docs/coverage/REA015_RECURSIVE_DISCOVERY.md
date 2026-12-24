# REA-015 — descoberta recursiva e classificação do pacote

**Checkpoint:** 2026-10-28 · **Issue:** [#17](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/17)

**Amostra original:** `userfreezer.zip` SHA-256 `f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671`. Executável `Faronics_DFS/DFStd.exe` SHA-256 `2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b`.

## Subciclos 1 e 2 — descoberta recursiva e identificação de formatos

O ZIP possui **23 entradas**, das quais **15 são arquivos** e **8 são diretórios**. Os arquivos são 1 EXE, 13 atalhos `.url` e 1 `.txt` (a extensão é apenas indicativa; o scanner valida o conteúdo).

| Local | Recursos PE observados | PE embutidos diretamente observados | Estado |
|---|---:|---:|---|
| `DFStd.exe` | **106** | **2** | Estrutura PE explorada, porém payload interno possivelmente compactado |
| `BINARY/CLOUD_INSTALLER/4105` | **72** | **0** | PE32 x86, seções `UPX0`/`UPX1`; conteúdo original não descompactado |
| `BINARY/RSC_WU_CMD_LINE/4105` | **12** | **0** | PE32 x86, seções `UPX0`/`UPX1`; conteúdo original não descompactado |
| **Total de folhas nos 3 diretórios PE** | **190** | **2** | Apenas inventário **visível** de recursos PE |

### Outras evidências relevantes

- Recurso `BINARY/STD_INSTALL_SIB/4105`: **152.243 bytes**, SHA-256 `791d980f9f329d37d1abab02e334208991c68c162b086b68bbe975d73e1c74f3`, cabeçalho exato `SIB file: TsiLang binary translation data` (terminado em NUL). **Formato identificado como dados de traduções TsiLang**, com marcadores `PORTUGUESE`, `JAPANESE` e `CHINESE_SIMPLIFIED`. Seu esquema completo de registros permanece por validar; o recurso não é contabilizado como PE.
- `CLOUD_INSTALLER`: 9.821.321 bytes, SHA-256 `145c6b8461132fd077a42cee775aca318c2b697b5720283749e04fc6aa5b4772`; PE32 x86, 3 seções incluindo `UPX0`, `UPX1`, `.rsrc`.
- `RSC_WU_CMD_LINE`: 584.056 bytes, SHA-256 `454a1a6a576cce0b69acbf320fbeebb4909891ee7592f20afd9df992db6a1351`; PE32 x86, 3 seções incluindo `UPX0`, `UPX1`, `.rsrc`.
- Nomes `DeepFrz.sys`, `DeepFrzx64.sys`, `FarSpace.sys`, `FarSpaceX64.sys` foram encontrados em referências textuais anteriores; **nenhum driver PE completo foi confirmado no inventário atual**.
- Nenhum novo PE diretamente embutido foi identificado nas 84 folhas dos diretórios de recursos dos dois executáveis aninhados. Isso **não exclui** executáveis dentro de dados compactados ou de outros formatos.

### UPX — layout comprovado por cabeçalhos PE32

| Componente | UPX0 (raw / virtual) | UPX1 (raw / virtual) | Conclusão |
|---|---:|---:|---|
| CLOUD_INSTALLER | 0 / 5.636.096 bytes | 1.958.400 / 1.961.984 bytes | Região virtual não contém bytes originais no disco; nenhuma descompactação realizada |
| RSC_WU_CMD_LINE | 0 / 663.552 bytes | 136.704 / 139.264 bytes | Região virtual não contém bytes originais no disco; nenhuma descompactação realizada |

A relação de seções evidencia **empacotamento**, não identifica quantas funções existem no código descompactado nem prova que o parser tenha recuperado essas regiões.

## Nova ferramenta: inventário recursivo

`tools/rea_recursive_inventory.py` percorre ZIP → PE → folha de recurso → PE/ZIP embutido, sem gravar os bytes recuperados em disco. Classifica arquivos por assinatura (não apenas extensão), reconhece o cabeçalho exato de dados TsiLang, atribui hash SHA-256 por folha, inspeciona arquitetura, seções executáveis e layout UPX sem descompactar, distingue referências a nomes de drivers de binários `.sys` efetivos e registra formatos desconhecidos. Os limites de profundidade, arquivos, bytes descompactados e número de nós impedem expansão ilimitada.

```bash
python -m unittest discover -s tests -v
python -m tools.rea_recursive_inventory --archive userfreezer.zip \
  --expect-sha256 f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671 \
  --json rea015_inventory.json --markdown rea015_inventory.md
python -m tools.rea_progress --check
python -m tools.rea_coverage --check
```

**Reprodutibilidade:** os números deste documento são um checkpoint local de inspeção estática do pacote original. O CI exercita a ferramenta sobre **fixtures sintéticas**, não inclui a amostra comercial. Regenerar o inventário antes de declarar o escopo fechado.

## Subciclo 3 — distinguir 'MZ' isolado de PE válido

Uma varredura conservadora dos **190 recursos visíveis** examinou ocorrências de `MZ` em **posições não iniciais**. Foram encontrados **167 marcadores** (151 nos recursos do executável principal e 16 nos recursos do CLOUD_INSTALLER; 0 no RSC_WU_CMD_LINE). **Nenhum dos 167 validou como novo PE** com o parser de cabeçalhos e seções.

As duas ocorrências `MZ` na posição inicial de recursos do executável principal correspondem aos dois PEs já inventariados, e não representam módulos adicionais.

A ferramenta `tools/rea_embedded_pe_candidates.py` separa `invalid_mz_hits` de `valid_pe_candidates` e impõe limites para o número de marcadores/recursos. Ela não executa código, não descompacta UPX e não publica bytes proprietários. **Ausência de outro PE válido nesses offsets não exclui código oculto por compressão, criptografia, instaladores externos ou recursos de formato desconhecido.**

Reproduzir com `python -m tools.rea_embedded_pe_candidates --archive userfreezer.zip --expect-sha256 f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671 --json rea015_pe_candidates.json`.

## Subciclo 4 — superfície do empacotador e ponto de entrada

O levantamento verificou os RVAs de entrada `0x73EDD0` (CLOUD_INSTALLER) e `0x0C41B0` (RSC_WU_CMD_LINE), com offset de entrada correspondente a `0x1DE1D0` e `0x0215B0`. Ambos pertencem à seção física `UPX1` e trazem marcador `UPX!` no cabeçalho. Os hashes dos **2.095.104 bytes de payloads empacotados fisicamente presentes** estão no [checkpoint de superfície UPX](UPX_SURFACE_2026-10-28.md); **o código original ainda não foi recuperado**.

Esses bytes foram incluídos no monitoramento de cobertura como **física compactada**, explicitamente **fora** do denominador de código reconstruído e da porcentagem semântica.

## Subciclo 5 — descoberta de overlay ainda não classificado

A inspeção de três PEs revelou uma região adicional no `CLOUD_INSTALLER`, após a última seção física (`0x1E4800`), com **7.836.809 bytes** e SHA-256 `9453669c5ae280cb8718761159895da425168ccbba1e4e56d376b5165554b9e2`. Essa região está **fora das seções UPX0/UPX1** já medidas e não tem formato identificado; não deve ser contabilizada como código recuperado, driver ou recurso sem prova. O [checkpoint REA-009](REA009_DRIVER_PROVENANCE.md) registra também a ausência de arquivos .sys diretamente no ZIP e as tabelas de certificados estruturais dos executáveis.

O próximo loop REA-015 deverá investigar a estrutura do overlay, identificar componentes que ele eventualmente contenha e conferir dependências externas. **Não fechar a descoberta com base somente no inventário visível.**

## Subciclo 6 — overlay com enquadramento observável (29/10/2026)

O [relatório REA-015/F](REA015_OVERLAY_FRAME_2026-10-29.md) registra a hipótese de estrutura de comprimento/sentinelas no overlay de **7.836.809 bytes** do CLOUD_INSTALLER: `0x69ABCD69` nos offsets relativos `0x0C` e `0x779481`, DWORD no `+0x24` igual ao comprimento total, e divisão provisória em 96 / 7.836.705 / 8 bytes. A busca encontrou **116 ocorrências MZ, nenhuma validada como PE**; não foram detectadas assinaturas fortes dos arquivos ZIP/7z/CAB/RAR/XZ/ELF pesquisados. A alta entropia não identifica compressão nem cifragem. **O corpo permanece opaco e pode conter componentes não recuperados.** O CI testa somente fixtures sintéticas.

## Subciclos G/H — candidatos de codec e rotinas x86 do cabeçalho (29/10/2026)

Uma sondagem limitada de zlib/gzip no corpo opaco testou **3.544** cabeçalhos zlib plausíveis e **1** prefixo gzip, sem confirmar fluxos decodificáveis nesses limites. Isso não identifica a transformação.

O [novo relatório da REA-015/H](REA015_READER_TRACE_2026-10-29.md) registra **25 âncoras estáticas de instruções** verificadas no `DFStd.exe`: uma sequência lê 96 bytes para `[ebx+0x10]`, outra valida o marcador `0x69ABCD69` em `[ebx+0x1C]`, e a inicialização grava `0x60`, `0x301` e o marcador nas posições que correspondem aos deslocamentos +0x00, +0x08 e +0x0C do overlay. Há também validação do marcador após uma leitura de 8 bytes, e o helper de leitura chega a `KERNEL32.DLL!ReadFile` (IAT `0x00A16998`) por um thunk x86 comprovado. O formato da estrutura **parece ser comum**, mas o uso dessa rotina especificamente para o overlay do CLOUD_INSTALLER **não está comprovado em execução** e o corpo ainda não foi decodificado.

## Subciclo I — handle, buffer e XOR condicional (29/10/2026)

O [rastreamento REA-015/I](REA015_HANDLE_FLOW_2026-10-29.md) verificou **41 instruções x86 e 13 chamadas diretas** no DFStd original: arquivo aberto por `CreateFileA` tem handle em `[contexto+0x04]`, reutilizado por `ReadFile`. Depois do cabeçalho, a rotina `0x74FD34` lê do mesmo contexto para o buffer `[owner+0x80]`, com tamanho de `[owner+0x58]`. Quando `[owner+0x60]&1` está ativo, a execução pode alcançar `0x74F87C`, que contém `xor byte [esi],al` em `0x74F89B`. A origem anterior do caminho, as condições completas da transformação e o vínculo com os **7.836.705 bytes** do corpo CLOUD_INSTALLER ainda não foram validados.

## Subciclo J — flag e estado de transformação (29/10/2026)

O [relatório REA-015/J](REA015_TRANSFORM_STATE_2026-10-29.md) registra **74 instruções com opcodes conferidos na amostra** e **7 chamadas diretas** da família de rotinas que prepara a flag, escolhe quatro DWORDs e calcula bytes para o XOR. O valor inicial de `[owner+0xA4]` é **9**; `0x75061C` apaga o bit 3 e `[owner+0x60]` preserva o bit 0. Os parâmetros são derivados de strings por `0x74F804` e selecionados entre dois vetores, com fallback quando o secundário é todo zero. Um modelo **apenas sintético** interpreta `0x74F8AC/0x74F8D4` como cálculo com `IDIV 177`, mistura `171`, multiplicação por `32767` e XOR dos bytes alto/baixo; **sem decodificação do recurso original**.

## Subciclo K — caminho da string e fallback de relógio (29/10/2026)

O [checkpoint REA-015/K](REA015_KEY_INPUT_2026-10-29.md) apresenta uma cadeia estática de **39 instruções e 11 chamadas diretas**: um chamador em `0x00467D45` fornece nome de arquivo por argumento e passa **string principal NULL** ao construtor; a rotina `0x0074F804` deixa o conjunto principal de quatro DWORDs zerado. Em `0x00467D83`, a rotina de fallback percorre `0x00750C60` / `0x0076B6C4` e alcança `KERNEL32.DLL!GetLocalTime`; uma conversão posterior alimenta a mesma função de quatro DWORDs. O vetor alternativo pode, portanto, depender da hora local. **Não se conhece a string temporal formatada nem o pathname efetivo, e não está comprovado que esse fluxo processe o corpo do CLOUD_INSTALLER.**

## Subciclo L — chamadas diretas e constante de tempo (29/10/2026)

O [relatório REA-015/L](REA015_DIRECT_CALLERS_2026-10-29.md) documenta a varredura **somente de CALL E8-rel32 na seção executável**: **11** referências diretas a `0x750F1C`, todas com string principal imediatamente passada como `NULL`; **7** referências a `0x750C60`; **4** a `0x74F804`; e **2** a `0x74F914`. Duas referências adicionais a `0x74F804` derivam ponteiros de variáveis locais e **não têm vínculo comprovado com o leitor do overlay**. Foi também confirmada a constante C de **32 bytes** em `0x009D71B4`, usada na formatação temporal, sem conhecer o valor efetivo em execução. Chamadas indiretas e processamento real do CLOUD_INSTALLER continuam desconhecidos.

## Subciclo M — proveniência do pathname e amostra delimitada de indireções (29/10/2026)

O [relatório REA-015/M](REA015_PATH_INDIRECT_2026-10-29.md) confirma, por **39 âncoras de instrução e 10 chamadas diretas**, que o pathname recebido por `0x467CF8` é encaminhado a `GetFileAttributesA`, condicionalmente `SetFileAttributesA`, e então ao construtor que alcança `CreateFileA`. Uma rota alternativa obtém o ponteiro de uma estrutura via `0x407334`, podendo devolver string vazia. Oito janelas estáticas somando **471 bytes** não contêm padrões `FF /2` ou `FF /4` candidatos a chamadas/saltos indiretos. **Essa medida não fecha todas as chamadas indiretas da aplicação nem identifica o pathname concreto em execução.** Falta ligar o handle ao overlay CLOUD_INSTALLER com observações de VM e hashes de bytes lidos.

## Subciclo N — correlator offline para evidência real de arquivo (29/10/2026)

O [plano REA-015/N](REA015_RUNTIME_CAPTURE_PLAN_2026-10-29.md) introduz `tools/rea_runtime_file_correlation.py`, que **não executa o instalador**: recebe um registro local sanitizado de eventos `CreateFileA`/`ReadFile`, valida PID/handle/ordem/offset/limites e confronta SHA-256 do arquivo e dos buffers retornados com os bytes do PE `CLOUD_INSTALLER` ou do overlay, extraídos somente em memória e fixados por hashes originais. **18 testes sintéticos** exercitam correspondências e negativas; leituras sobrepostas não inflam cobertura. **Nenhum registro Win7 real foi obtido**; o resultado é explicitamente classificado como consistência local de hashes, não evidência autenticada de execução nem decodificação do corpo. REA-015 permanece aberta; recibos de certificação 0/8.

## Subciclo O — categorias de fechamento e veredito reprodutível (24/12/2026)

`tools/rea_recursive_inventory.py` passou a classificar **todo** item descoberto e **todo** nome de driver conhecido em exatamente uma de quatro categorias de fechamento: `extracted_confirmed_file` (arquivo extraído/confirmado por assinatura e, quando PE, por estrutura válida), `pe_candidate_unconfirmed` (assinatura `MZ` presente mas estrutura PE não confirmada), `name_reference_only` (apenas o nome aparece como string, sem bytes próprios) e `missing_unresolved` (nem arquivo nem nome encontrados, ou formato de dados não identificado). A nova função `evaluate_closure()` só relata **fechado** quando não resta nenhum item fora de `extracted_confirmed_file` — caso contrário lista exatamente os itens em aberto (`closure.open_items`).

Execução reprodutível contra a amostra pinada (SHA-256 `f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671`, validado localmente antes da execução):

```bash
python -m tools.rea_recursive_inventory --archive userfreezer.zip \
  --expect-sha256 f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671 \
  --json rea015_inventory.json --markdown rea015_inventory.md
```

Resultado real (não simulado):

- **205** artefatos/recursos visitados, **3** PEs com cabeçalho válido, **15** entradas de arquivo no ZIP.
- Classificação de fechamento: `extracted_confirmed_file` = **46**, `pe_candidate_unconfirmed` = **0**, `name_reference_only` = **0** (nenhum artefato de dados cai aqui; os quatro drivers caem abaixo), `missing_unresolved` = **159**.
- Os **4 nomes de driver conhecidos** (`DeepFrz.sys`, `DeepFrzx64.sys`, `FarSpace.sys`, `FarSpaceX64.sys`) resolvem todos para `name_reference_only`: nenhum binário `.sys` confirmado existe no ZIP ou nos dois PEs embutidos.
- `unresolved`: **161** itens — **159** folhas de recurso com formato não identificado (ícones, bitmaps, version info, dados de formulário fora dos sinais reconhecidos) e **2** PEs empacotados (`CLOUD_INSTALLER`, `RSC_WU_CMD_LINE`) com código original ainda não recuperado.
- `closure.open_items` soma **324** entradas (159 artefatos + 159 pendências de formato + 2 pendências de empacotamento + 4 drivers por nome), cada uma nomeando o caminho exato do item pendente — nenhuma permanece implícita.
- **Veredito:** `scope_closed = false`. **O inventário permanece explicitamente aberto.**

Composição dos 46 `extracted_confirmed_file`: 3 `observed_pe`, 14 `rtf_document`, 13 `url_shortcut`, 7 `png_image`, 4 `delphi_form_data`, 3 `jpeg_image`, 1 `text`, 1 `tsilang_translation_data` (soma 46 = 205 − 159). Os 159 `missing_unresolved` são todos `unclassified_data`: folhas de recurso (ícones, bitmaps não-PNG, tabelas de version info, dados de formulário) cujo conteúdo não casa com nenhuma assinatura reconhecida por `classify()`. A mudança deste subciclo não é na contagem — é que cada um desses 159 itens agora está rotulado e listado individualmente em `closure.open_items`, em vez de apenas somado, de modo que o fechamento depende de resolver cada item nomeado, não de uma contagem agregada.

`tools/rea_coverage.py` ganhou `reconcile()`, chamado automaticamente por `validate()`: rejeita duas entradas do manifesto (`components` + `identified_data_resources`) com o mesmo `path` ou o mesmo `sha256` sob ids diferentes (artefato duplicado) e rejeita um `path` aninhado (`pai::filho`) cujo contêiner pai não esteja listado no manifesto (entrada órfã). `docs/coverage/scope.json` já passa nessa checagem sem alterações: os três PEs e o recurso TsiLang aninhado referenciam corretamente seus contêineres pai, e nenhum `path`/`sha256` se repete.

## O que permanece para concluir REA-015

1. A classificação do cabeçalho SIB como TsiLang e o esquema interno dos registros (seções/propriedades/comprimentos por idioma) foram concluídos (REA-015/U e V). O texto traduzido em si permanece, por desenho, nunca lido/armazenado.
2. O layout de seções UPX0/UPX1 foi identificado; **resta obter cobertura verificável do código descompactado**, sob controle de tamanho e sem executar drivers (2 PEs empacotados, ver pendências `packed_pe_uncompressed_code_unavailable`).
3. Conferir módulos externos, drivers e dependências de instalação autorizadas; encadear ao REA-009. Os 4 nomes de driver conhecidos permanecem em `name_reference_only`.
4. Resolver individualmente os **159 recursos `missing_unresolved`** listados em `closure.open_items` (Subciclo O): identificar ou descartar formato para cada folha antes de reclassificá-la.
5. `docs/coverage/scope.json` já está reconciliado por `tools.rea_coverage.reconcile()` (sem entradas órfãs ou duplicadas); `discovery_closed` só pode mudar para `true` depois que o gate `evaluate_closure()` deste documento relatar `scope_closed: true` sobre a amostra real.

**Status:** **REA-015 aberta / em execução por ciclos**, não concluída. O gate de fechamento (Subciclo O) relata explicitamente `scope_closed: false` com 324 itens nomeados em aberto. Este relatório não certifica 100% de códigos, funções, interfaces, semântica ou Windows 7 SP1.
