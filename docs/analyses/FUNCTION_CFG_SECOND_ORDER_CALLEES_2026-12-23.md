# REA-016 — sexta, sétima e oitava funções com CFG delimitado

**Data:** 2026-12-23 · **Artefato:** `Faronics_DFS/DFStd.exe` · **SHA-256:** `2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b` · **ZIP:** `f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671` · **Issue:** [#18](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/18).

[FUNCTION_CFG_HASH_TIME_CALLEES_2026-12-23.md](FUNCTION_CFG_HASH_TIME_CALLEES_2026-12-23.md) decodificou `FUN_0076B0D8` e `FUN_0076AEAC` e deixou três alvos de chamada sem reivindicação: `0x76b090`, `0x76a868` e `0x76ae4c`. Este ciclo decodifica exatamente esses três, sem avançar além deles.

## FUN_0076B090

24/24 instruções, 3 blocos, sem laço, `ret` confirmado. Chama `0x76a868` com `(push 0x30, push 0x58)` — o **mesmo par de literais** que `FUN_0076AEAC` usa para chamar o mesmo alvo. Se o retorno for zero, devolve zero; caso contrário encaminha `[EBP+0xC]`, `[EBP+0x8]` e o ponteiro retornado para `0x76af0c`. Esse endereço é exatamente o fim exclusivo da janela de `FUN_0076AEE4` (`docs/contracts/rea016_function3.json`) — ou seja, a função imediatamente seguinte no binário, ainda não decodificada.

## FUN_0076A868

30/30 instruções, 8 blocos, sem laço, `ret` confirmado. Chama `0x76a8a4` primeiro; se o retorno for zero, devolve zero sem usar `[EBP+0x8]`/`[EBP+0xC]` diretamente aqui — os literais `0x30`/`0x58` passados pelos dois chamadores são, portanto, consumidos dentro de `0x76a8a4`, não nesta função. Caso contrário, soma o deslocamento retornado a `[EBP+0x8]`, lê um ponteiro ali e, se nulo, chama `0x75c540` com `[EBP+0xC]` para preenchê-lo antes de retornar.

## FUN_0076AE4C

40/40 instruções, 5 blocos, sem laço, `ret` confirmado. Testa os três parâmetros por não-zero; se qualquer um for zero, pula direto para o epílogo. Caso contrário lê sete campos de deslocamentos fixos (`0x0`, `0x4`, `0x8`, `0xc`, `0x10`, `0x14+0x76c`, `0x18`) a partir do ponteiro `[EBP+0xC]`, dois deles usados como índice em tabelas fixas (`0x9d7210`, `0x9d71d8`), e empilha tudo junto com um ponteiro fixo em `0x9d71b4` e `[EBP+0x8]` antes de chamar `0x760de4` com 10 argumentos de pilha (`0x28` bytes). A forma do argumento (ponteiro de formato fixo + vários campos) **sugere** uma chamada de formatação/log, mas isso é hipótese, não fato verificado.

## O que isso NÃO estabelece

- Semântica de `0x76af0c`, `0x76a8a4`, `0x75c540` e `0x760de4` — quatro novos alvos de chamada direta, não decodificados neste ciclo.
- O significado das tabelas fixas em `0x9d7210`/`0x9d71d8`/`0x9d71b4` (dados, fora do escopo desta ferramenta de CFG).
- Qualquer ligação com `DeviceIoControl`, drivers ou licenciamento: todo este grupo continua no mesmo caminho de fallback de horário local já descrito em [REA015_KEY_INPUT_2026-10-29.md](../coverage/REA015_KEY_INPUT_2026-10-29.md).
- Qualquer fechamento de REA-016: o denominador de bytes executáveis do PE principal (5.246.976 bytes) continua, em sua esmagadora maioria, fora de qualquer janela decodificada.

## Reproduzir

```bash
python -m unittest discover -s tests -v
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76b090 --stop 0x76b0bf --json cfg_76b090.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76a868 --stop 0x76a8a3 --json cfg_76a868.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76ae4c --stop 0x76aea9 --json cfg_76ae4c.json
```
