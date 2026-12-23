# REA-016 — nona, décima, décima primeira e décima segunda funções com CFG delimitado

**Data:** 2026-12-23 · **Artefato:** `Faronics_DFS/DFStd.exe` · **SHA-256:** `2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b` · **ZIP:** `f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671` · **Issue:** [#18](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/18).

[FUNCTION_CFG_SECOND_ORDER_CALLEES_2026-12-23.md](FUNCTION_CFG_SECOND_ORDER_CALLEES_2026-12-23.md) decodificou `FUN_0076B090`, `FUN_0076A868` e `FUN_0076AE4C`, e deixou quatro alvos sem reivindicação: `0x76af0c`, `0x76a8a4`, `0x75c540` e `0x760de4`. Este ciclo decodifica exatamente esses quatro.

## FUN_0076AF0C

145/145 instruções, 19 blocos, **primeira função desta cadeia com laços**: um desvio retroativo natural (`0x76afa3`→`0x76af7d`) e um segundo desvio retroativo (`0x76b071`→`0x76b060`). Faz cadeias repetidas de divisão inteira sem sinal por `0x3c` (60), `0x18` (24), `0x7` (7) e `0x88f8` (35064) — forma compatível com (mas não comprovadamente) a decomposição de uma contagem numérica de dia/hora em campos tipo calendário. Uma chamada condicional a `0x76b2f4`, condicionada a `[EBP+0x10]` não-zero e uma flag em `ds:0x9d73a8` não-zero. Escreve um buffer de 9 dwords via `rep movs` em dois caminhos de saída diferentes. Esse endereço de entrada é exatamente o fim exclusivo da janela de `FUN_0076AEE4` (`docs/contracts/rea016_function3.json`) — contíguo no binário, não só no grafo de chamadas.

## FUN_0076A8A4

12/12 instruções, 3 blocos, sem laço. **Não tem o prólogo padrão** (`push ebp`/`mov ebp,esp`) desta base de código — abre direto com `push ebx`, uma forma atípica frente às demais funções já decodificadas. Chama `0x40252a` duas vezes em torno de uma chamada condicional a `0x76a8cc`, que só roda se o campo `[EAX+0x50]` lido por `0x40252a` for zero — padrão clássico de singleton/cache com inicialização preguiçosa.

## FUN_0075C540

8/8 instruções, 1 bloco, sem laço. Encaminha seu único argumento para uma **chamada indireta** através de um ponteiro fixo em `ds:0x9d5264` (não uma chamada direta — por isso a lista `direct_calls` da ferramenta fica corretamente vazia). Três funções-irmãs quase idênticas aparecem logo em seguida no binário, apontando para `ds:0x9d5260` e `ds:0x9d5268`, e uma quarta função em `0x75c578` inicializa todos esses ponteiros com endereços fixos de código na primeira utilização. Essa forma — uma tabela de ponteiros de função vinculados preguiçosamente para alocar/liberar/realocar — é o padrão de indireção do gerenciador de memória do Borland/Delphi RTL, **publicamente documentado** (`System.GetMemoryManager`/`SetMemoryManager`), não um mecanismo proprietário da Faronics.

## FUN_00760DE4

17/17 instruções, 1 bloco, sem laço. Zera um byte em `[EBP+0x8]` (seu próprio buffer de saída), empilha um ponteiro fixo (`0x760dbc`) junto com os três parâmetros recebidos e dois slots zero/nulos, e encaminha tudo para `0x761384`. Uma função-irmã quase idêntica em `0x760e0c` repete a mesma forma com seu próprio literal fixo, compatível com uma pequena família de pontos de entrada de formatação tipada que compartilham uma implementação genérica.

## O que isso NÃO estabelece

- Semântica de `0x76b2f4`, `0x40252a`, `0x76a8cc` e `0x761384` — quatro novos alvos de chamada direta, não decodificados neste ciclo.
- Os corpos reais dos ponteiros do gerenciador de memória (`0x75c9d4`, `0x75c99c`, `0x75c9b8`, `0x75c9f8`, `0x75ca4c`).
- Qualquer ligação com `DeviceIoControl`, drivers ou licenciamento: todo este grupo continua no mesmo caminho de fallback de horário local já descrito em [REA015_KEY_INPUT_2026-10-29.md](../coverage/REA015_KEY_INPUT_2026-10-29.md).
- Qualquer fechamento de REA-016: o denominador de bytes executáveis do PE principal (5.246.976 bytes) continua, em sua esmagadora maioria, fora de qualquer janela decodificada.

## Reproduzir

```bash
python -m unittest discover -s tests -v
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76af0c --stop 0x76b08f --json cfg_76af0c.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76a8a4 --stop 0x76a8ca --json cfg_76a8a4.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x75c540 --stop 0x75c550 --json cfg_75c540.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x760de4 --stop 0x760e0c --json cfg_760de4.json
```
