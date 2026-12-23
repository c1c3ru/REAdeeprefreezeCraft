# REA-016 — terceira função com CFG delimitado

**Data:** 2026-12-23 · **Artefato:** `Faronics_DFS/DFStd.exe` · **SHA-256:** `2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b` · **ZIP:** `f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671` · **Issue:** [#18](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/18).

Até este ciclo, apenas duas funções do executável principal tinham CFG delimitado (ver [FUNCTION_CFG_2026-10-28.md](FUNCTION_CFG_2026-10-28.md)). Esta é a terceira, decodificada com a mesma ferramenta (`tools/rea_function_cfg.py`, `objdump -D -M intel`, sem execução).

## Como a entrada foi escolhida

O endereço `0x76aee4` não é um palpite novo: já era um alvo de chamada **byte-pinado** em `tools/rea_key_input_provenance.py` (REA-015/K), âncora `hash_formatted_time_entry`, com a primeira instrução `55` (`push ebp`) confirmada naquele checkpoint. Isso dá um segundo trilho de evidência independente — proveniência de chamada (REA-015/K) e CFG local (REA-016) concordam sobre o mesmo endereço de entrada.

## Observações verificadas

| Critério | Valor |
|---|---|
| VA inicial (candidata) | `0x0076AEE4` |
| Fim exclusivo | `0x0076AF0C` |
| Instruções decodificadas | 21 |
| Instruções alcançáveis a partir da entrada proposta | 21 (nenhuma inalcançável) |
| Blocos básicos | 6 |
| Arestas retroativas | 0 (sem laço) |
| `ret` observado no fim da janela | sim |
| Saltos não resolvidos dentro da janela | 0 |
| Chamadas diretas fora da janela | `0x0076B0D8`, `0x0076AEAC` (ambas não resolvidas por este ciclo) |
| Leitura de argumento de pilha | `[EBP+0x08]` |

A função testa se `[EBP+0x08]` é não-nulo; se for, empilha o valor e chama `0x76b0d8`, guardando o resultado em `EBX`. Se `EBX` continuar não-nulo, chama `0x76aeac` com `EBX` como argumento; caso contrário zera `EAX`. Termina com `pop ebx` / `pop ebp` / `ret`. Não há laço, não há chamada de API importada dentro da janela, e os dois alvos de chamada (`0x76b0d8`, `0x76aeac`) permanecem **não decodificados** por este ciclo — nenhuma afirmação é feita sobre o que fazem.

## Limites de confiança

- O prólogo (`push ebp`) e o `ret` tornam os limites plausíveis, não comprovados como os limites exatos reconhecidos pelo compilador original.
- `0x76b0d8` e `0x76aeac` são apenas endereços de chamada direta observados; nenhuma CFG, prólogo ou semântica foi verificada para eles aqui.
- Esta função não contém `CreateFileA`/`DeviceIoControl`; ela é parte da cadeia de fallback de horário local já descrita em [REA015_KEY_INPUT_2026-10-29.md](../coverage/REA015_KEY_INPUT_2026-10-29.md), não do caminho principal de I/O do driver.
- Decodificar mais uma função **não fecha** REA-016: o denominador de instruções/bytes do executável principal continua, em sua esmagadora maioria, fora de qualquer janela decodificada (ver `docs/coverage/STATUS.md`).

## Reproduzir

```bash
python -m unittest discover -s tests -v
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76aee4 --stop 0x76af0c --json cfg_hash_formatted_time.json
```

A amostra comercial não é incluída no repositório; a saída JSON contém apenas metadados de fluxo, sem bytes do executável.
