# REA-016 — quarta e quinta funções com CFG delimitado

**Data:** 2026-12-23 · **Artefato:** `Faronics_DFS/DFStd.exe` · **SHA-256:** `2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b` · **ZIP:** `f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671` · **Issue:** [#18](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/18).

[FUNCTION_CFG_2026-12-23.md](FUNCTION_CFG_2026-12-23.md) decodificou `FUN_0076AEE4` e deixou explicitamente **sem reivindicação** os dois alvos de chamada direta que ela usa: `0x76b0d8` e `0x76aeac`. Este ciclo decodifica ambos com a mesma ferramenta (`tools/rea_function_cfg.py`), fechando esse par de incertezas declaradas — e abrindo três novas, menores (ver "Limites" abaixo).

## FUN_0076B0D8

| Critério | Valor |
|---|---|
| VA inicial | `0x0076B0D8` |
| Fim exclusivo | `0x0076B0FD` |
| Instruções decodificadas/alcançáveis | 17 / 17 |
| Blocos básicos | 3 |
| Laços | nenhum |
| `ret` no fim da janela | sim |
| Chamada direta fora da janela | `0x0076B090` |

Lê `[EBP+0x08]` como ponteiro, desreferencia o primeiro DWORD e compara com um valor fixo em `ds:0x9d73a4`. Se o valor do ponteiro for menor ou igual, retorna `0` imediatamente; caso contrário, chama `0x76b090` com a diferença e `1` empilhados, e retorna o resultado dessa chamada. Nenhum laço, nenhuma API importada, nenhum desvio não resolvido dentro da janela.

## FUN_0076AEAC

| Critério | Valor |
|---|---|
| VA inicial | `0x0076AEAC` |
| Fim exclusivo | `0x0076AEE2` |
| Instruções decodificadas/alcançáveis | 25 / 25 |
| Blocos básicos | 4 |
| Laços | nenhum |
| `ret` no fim da janela | sim |
| Chamadas diretas fora da janela | `0x0076A868`, `0x0076AE4C` |

Testa `[EBP+0x08]` por não-zero; se zero, retorna `0`. Caso contrário, chama `0x76a868` com `(0x30, 0x58)` empilhados (padrão compatível com alocação de tamanho fixo), desloca o ponteiro retornado em `0x24` bytes, e chama `0x76ae4c` com esse ponteiro deslocado, o argumento original e o literal `0x9d71d5`. Retorna o ponteiro deslocado.

## O que isso NÃO estabelece

- O que `0x76b090`, `0x76a868` e `0x76ae4c` fazem — três novos alvos de chamada direta, não decodificados neste ciclo.
- O significado dos valores fixos em `0x9d73a4` e `0x9d71d5` (dados, não código, fora do escopo desta ferramenta de CFG).
- Qualquer ligação com `DeviceIoControl`, drivers ou licenciamento: estas duas funções fazem parte do mesmo grupo de fallback de horário local já descrito em [REA015_KEY_INPUT_2026-10-29.md](../coverage/REA015_KEY_INPUT_2026-10-29.md), não do caminho de I/O do driver.
- Qualquer fechamento de REA-016: o denominador de bytes executáveis do PE principal (5.246.976 bytes) continua, em sua esmagadora maioria, fora de qualquer janela decodificada.

## Reproduzir

```bash
python -m unittest discover -s tests -v
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76b0d8 --stop 0x76b0fd --json cfg_76b0d8.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76aeac --stop 0x76aee2 --json cfg_76aeac.json
```
