# REA-016 — novo fio de CFG: o agrupamento de hash de chave e fallback de horário do REA-015/K

**Data:** 2026-12-23 · **Artefato:** `Faronics_DFS/DFStd.exe` · **SHA-256:** `2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b` · **ZIP:** `f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671` · **Issue:** [#18](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/18).

A cadeia de CFG anterior (`FUN_0076AEE4`, REA-015/K `hash_formatted_time_entry`, perseguida nas PRs #55 a #61) terminou sem novos alvos. Em vez de parar, revisitei as evidências já byte-pinadas de `tools/rea_key_input_provenance.py` (`ANCHORS`/`EDGES`, REA-015/K) e encontrei nove alvos de chamada ali referenciados que **nunca tinham sido decodificados estruturalmente**: `0x750f1c`, `0x74f914`, `0x750ae8`, `0x74f804`, `0x750c60`, `0x76b6c4`, `0x900ea0`, `0x74f7ac`, `0x750c24`. Este ciclo abre essa nova frente decodificando quatro deles — exatamente os nomeados pelos âncoras `inner_hash_call`/`fallback_hash_call`, `secondary_key_zero_test`, `site_flags_setter` e `time_fallback_callsite`.

## FUN_0074F804 — o alvo de `inner_hash_call`/`fallback_hash_call`

53/53 instruções, 10 blocos, três desvios retroativos (dois laços genuínos de mistura + um de verificação de comprimento). Zera um buffer de saída de 16 bytes (4 dwords) em `[EBP+0x8]`. Se `[EBP+0xC]` for uma string C não nula e não vazia, itera byte a byte: para cada byte, mistura os 4 dwords do buffer com um padrão de deslocamento-esquerda-7 / xor-com-o-byte / realimentação por deslocamento-direita — a forma de um hash contínuo ou escalonamento de chave de cifra simples, não uma função de biblioteca documentada. Chama `0x75de94` a cada iteração para reconferir o comprimento da string contra o contador do laço.

## FUN_0074F7AC — o alvo de `secondary_key_zero_test`

16/16 instruções, 5 blocos, um laço. Testa os mesmos 4 dwords (16 bytes, mesmo tamanho do buffer de saída de `FUN_0074F804`) por serem exatamente zero — retorna falso no primeiro dword não-zero, verdadeiro só se todos forem zero. Um teste puro de "este slot de chave está vazio?", sem chamadas.

## FUN_00750C24 — o alvo de `site_flags_setter`

19/19 instruções, 7 blocos, sem laço, sem chamadas. Zera um campo de flags em `[[EBP+0x8]+0xA4]`, então faz `OR` com o bit `0x8` se `[EBP+0xC]` for não-zero e com o bit `0x1` se `[EBP+0x10]` for não-zero — um setter puro de dois bits.

## FUN_00750C60 — o alvo de `time_fallback_callsite`

22/22 instruções, **um único bloco básico**, sem desvio, sem laço. **Confirma empiricamente o nome do âncora REA-015/K**: chama `0x76b6c4` para obter um valor de horário local num slot de pilha, encaminha o endereço desse slot para `FUN_0076AEE4` — a mesma função totalmente decodificada e perseguida até o fim nas PRs #55–#61 — para formatá-lo, e então chama `FUN_0074F804` para hashear o resultado formatado num buffer em `[EBX+0xAC]`. **Esta é a primeira ligação estrutural direta entre a trilha de evidências do REA-015/K e a cadeia de CFG do REA-016**: o alvo que o REA-015/K só havia byte-pinado agora é provado, por chamada direta decodificada, realmente invocar a função que o REA-016 decodificou de forma independente.

## O que isso NÃO estabelece

- Semântica de `0x75de94` e `0x76b6c4` — dois novos alvos de chamada direta, não decodificados neste ciclo.
- Por que um valor derivado de horário alimenta um slot de hash/chave (fallback de licenciamento? anti-replay? outra coisa?) — isto é evidência estrutural, não uma afirmação comportamental.
- Identidade exata do algoritmo de mistura de 16 bytes em `FUN_0074F804` (hash nomeado, cifra, ou construção própria).
- Qualquer ligação com `DeviceIoControl`, drivers ou licenciamento ativo: nenhum destes quatro alvos toca I/O de driver.
- Qualquer fechamento de REA-016: cinco dos nove alvos originalmente identificados nesta nova frente (`0x750f1c`, `0x74f914`, `0x750ae8`, `0x900ea0`) permanecem sem reivindicação, além dos dois novos (`0x75de94`, `0x76b6c4`) surgidos neste ciclo.

## Reproduzir

```bash
python -m unittest discover -s tests -v
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x74f804 --stop 0x74f87b --json cfg_74f804.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x74f7ac --stop 0x74f7ca --json cfg_74f7ac.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x750c24 --stop 0x750c5e --json cfg_750c24.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x750c60 --stop 0x750c90 --json cfg_750c60.json
```
