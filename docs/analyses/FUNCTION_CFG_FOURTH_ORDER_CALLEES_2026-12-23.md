# REA-016 — décima terceira, décima quarta e décima quinta funções com CFG delimitado (e um resultado negativo honesto)

**Data:** 2026-12-23 · **Artefato:** `Faronics_DFS/DFStd.exe` · **SHA-256:** `2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b` · **ZIP:** `f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671` · **Issue:** [#18](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/18).

[FUNCTION_CFG_THIRD_ORDER_CALLEES_2026-12-23.md](FUNCTION_CFG_THIRD_ORDER_CALLEES_2026-12-23.md) decodificou `FUN_0076AF0C`, `FUN_0076A8A4`, `FUN_0075C540` e `FUN_00760DE4`, e deixou quatro alvos sem reivindicação: `0x76b2f4`, `0x40252a`, `0x76a8cc` e `0x761384`. Este ciclo decodifica os três primeiros de forma limpa e documenta o quarto como um **resultado negativo**: a ferramenta não consegue fechá-lo, e isso é relatado em vez de forçado.

## FUN_0076B2F4

27/27 instruções, 3 blocos, sem laço. **Despachante com ponteiro de função substituível (hook)**: se um slot global em `ds:0x9d73a0` for diferente de zero, encaminha os quatro argumentos para ele via chamada **indireta**; caso contrário, cai para uma chamada direta ao padrão fixo em `0x76b158` com os mesmos quatro argumentos. Dois blocos terminam cada um com seu próprio `ret`, ambos alcançáveis e fechando a função de forma limpa.

## FUN_0040252A

4/4 instruções, 1 bloco, sem laço nem ramo. `mov eax, ds:[0x90209f]; mov edx, fs:[0x2c]; mov eax,[edx+eax*4]; ret`. `fs:[0x2c]` é o campo `ThreadLocalStoragePointer`, **publicamente documentado** do Thread Environment Block do Win32; `ds:0x90209f` é lido como um índice de slot TLS. Essa forma corresponde ao padrão público de acesso a armazenamento local de thread do Win32/Delphi RTL — não é um mecanismo proprietário.

## FUN_0076A8CC

61/61 instruções, 10 blocos, sem laço. Reutiliza primeiro uma cabeça de lista livre em `ds:0xa0e540`/`ds:0xa0e53c` (via `0x76adac`); só chama `GetMem` (`0x75c540`) para uma alocação de tamanho fixo lido de `ds:0x9d77f4` quando a lista livre está vazia. **Esta decodificação confirma diretamente, por chamada concreta e não só por forma estrutural**, que `0x75c540`/`0x75c550` são os wrappers `GetMem`/`FreeMem` contratados em `docs/contracts/rea016_third_order_callees.json` — esta função chama os dois pelo endereço. Zera vários campos e chama condicionalmente `0x75ddcb` (hipótese: `FillChar`/`memset`) para limpar o restante do bloco alocado. Libera um contador/trava via `0x76adbc` antes de retornar.

## FUN_00761384 — resultado negativo, não decodificado

A desmontagem manual além da região alcançável pela ferramenta mostra um **scanner de string de formato estilo printf**: um laço byte a byte sobre a string de entrada, tratamento de escape `%`, e um `switch` limitado (`jmp DWORD PTR [ecx*4+0x76147b]`, com verificação de faixa contra `0x1b`) sobre caracteres de especificador de formato — compatível com (mas não comprovadamente) uma implementação estilo `vsprintf`/`Format`.

Rodando `tools/rea_function_cfg.py` nessa janela (`--entry 0x761384 --stop 0x761d48`, 2499 bytes, dentro do limite de 4096): **775 instruções decodificadas, apenas 110 alcançáveis, 665 inalcançáveis**, com um `unresolved_edges` relatando o salto indireto em `0x761474`. Isso **não** atinge a barra que toda outra função deste arquivo atinge (`reachable_instructions == decoded_instructions`, `unresolved_edges == []`), então **não foi adicionada** a `docs/coverage/scope.json` como `decoded_interval`. É registrada em `docs/contracts/rea016_fourth_order_callees.json` sob a chave `not_decoded`, com o resultado bruto da ferramenta anexado — um resultado negativo honesto, não uma função decodificada.

## O que isso NÃO estabelece

- Semântica de `0x76b158`, `0x76adac`, `0x76adbc` e `0x75ddcb` — quatro novos alvos de chamada direta, não decodificados neste ciclo.
- O conteúdo da tabela de desvio de `0x761384` nem a identidade exata dessa função (Delphi `Format`, `vsprintf` ou implementação própria).
- Qualquer ligação com `DeviceIoControl`, drivers ou licenciamento: todo este grupo continua no mesmo caminho de fallback de horário local já descrito em [REA015_KEY_INPUT_2026-10-29.md](../coverage/REA015_KEY_INPUT_2026-10-29.md).
- Qualquer fechamento de REA-016: o denominador de bytes executáveis do PE principal (5.246.976 bytes) continua, em sua esmagadora maioria, fora de qualquer janela decodificada.

## Reproduzir

```bash
python -m unittest discover -s tests -v
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76b2f4 --stop 0x76b32c --json cfg_76b2f4.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x40252a --stop 0x402539 --json cfg_40252a.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76a8cc --stop 0x76a971 --json cfg_76a8cc.json
# Resultado negativo (não decodificado, salto indireto):
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x761384 --stop 0x761d48 --json cfg_761384_NEGATIVE.json
```
