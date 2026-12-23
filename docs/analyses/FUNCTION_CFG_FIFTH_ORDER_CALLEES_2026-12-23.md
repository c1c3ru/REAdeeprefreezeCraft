# REA-016 — décima sexta a décima nona funções com CFG delimitado

**Data:** 2026-12-23 · **Artefato:** `Faronics_DFS/DFStd.exe` · **SHA-256:** `2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b` · **ZIP:** `f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671` · **Issue:** [#18](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/18).

[FUNCTION_CFG_FOURTH_ORDER_CALLEES_2026-12-23.md](FUNCTION_CFG_FOURTH_ORDER_CALLEES_2026-12-23.md) decodificou `FUN_0076B2F4`, `FUN_0040252A` e `FUN_0076A8CC`, e deixou quatro alvos sem reivindicação: `0x76b158`, `0x76adac`, `0x76adbc` e `0x75ddcb`. Este ciclo decodifica exatamente esses quatro.

## FUN_0076B158

142 instruções decodificadas, **141 alcançáveis** — uma instrução (`0x76b2a6`, um `jmp 0x76b2da` de 2 bytes) é relatada como inalcançável de forma explícita, não escondida: ela não tem nenhuma aresta predecessora na janela, duplica o `jmp` imediatamente anterior, e é um byte-par de código morto isolado, não um desvio não resolvido (`unresolved_edges` continua vazio). Esta é o padrão fixo chamado por `FUN_0076B2F4` quando seu slot de substituição (`ds:0x9d73a0`) não está definido. Função pura de aritmética e consulta de tabela — **zero chamadas** de qualquer tipo. Lê duas tabelas fixas de passo 4 bytes (`ds:0x9d7280`, `ds:0x9d7284`), indexadas por um laço de busca (único desvio retroativo da função) que procura a primeira entrada maior ou igual a um valor calculado de contagem de dias. Uma divisão por 7 aparece no meio da aritmética, e o resultado final é sempre reduzido a 0/1/2 — compatível com (mas não comprovadamente) uma verificação de dia da semana ou de validade de intervalo de data alimentando a cadeia de decomposição de dia/hora já vista em `FUN_0076AF0C`.

Um pequeno "setter" para o mesmo slot de substituição (`FUN_0076B2E4`, que grava `[EBP+0x8]` em `ds:0x9d73a0`) aparece imediatamente depois desta função no binário, confirmando a hipótese de "ponteiro de função substituível" de `FUN_0076B2F4` — mas não foi chamado por nada decodificado neste ciclo, então não é reivindicado aqui.

## FUN_0076ADAC e FUN_0076ADBC

7/7 instruções cada, 1 bloco, sem laço. Wrappers de um único argumento, quase idênticos byte a byte, encaminhando para endereços distantes fora da região `.text` principal (`0x900d7a` e `0x90104a`, respectivamente) — consistente com chamadas via thunk de IAT. Nenhum dos dois limpa a pilha após a chamada (sem `pop ecx`/`add esp` antes de `pop ebp`), compatível com a convenção `stdcall` do próprio alvo. `FUN_0076ADAC` é chamada no início de `FUN_0076A8CC`; `FUN_0076ADBC` é chamada em **todo** caminho de saída dessa mesma função — padrão clássico de aquisição/liberação de trava (`EnterCriticalSection`/`LeaveCriticalSection`, como hipótese, não confirmado por símbolo).

## FUN_0075DDCB

6/6 instruções, 1 bloco, sem prólogo padrão — lê seus três argumentos diretamente da pilha (`mov cl,[esp+8]; mov edx,[esp+0xc]; mov eax,[esp+4]`) e os encaminha como `EAX`=ponteiro, `EDX`=contagem, `CL`=valor para `0x75dd30` via chamada direta. **Essa disposição de registradores é a convenção documentada do `System.FillChar` do Delphi**, não uma chamada ao estilo C apenas por pilha — evidência concreta, não só de forma, de que este é o wrapper de `FillChar` já hipotetizado para este mesmo ponto de chamada em `docs/contracts/rea016_third_order_callees.json`. Um `jmp 0x75ddcb` de 2 bytes aparece logo após o `ret` desta função, mas fica fora da janela e não é reivindicado.

## O que isso NÃO estabelece

- Semântica de `0x900d7a`, `0x90104a` e `0x75dd30` — três novos alvos de chamada direta, não decodificados neste ciclo.
- O significado exato das tabelas fixas em `ds:0x9d7280`/`ds:0x9d7284` e das flags em `ds:0x9d739c`/`ds:0x9d739d`.
- Qualquer ligação com `DeviceIoControl`, drivers ou licenciamento: todo este grupo continua no mesmo caminho de fallback de horário local já descrito em [REA015_KEY_INPUT_2026-10-29.md](../coverage/REA015_KEY_INPUT_2026-10-29.md).
- Qualquer fechamento de REA-016: o denominador de bytes executáveis do PE principal (5.246.976 bytes) continua, em sua esmagadora maioria, fora de qualquer janela decodificada.

## Reproduzir

```bash
python -m unittest discover -s tests -v
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76b158 --stop 0x76b2e1 --json cfg_76b158.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76adac --stop 0x76adba --json cfg_76adac.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x76adbc --stop 0x76adca --json cfg_76adbc.json
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x75ddcb --stop 0x75dde1 --json cfg_75ddcb.json
```
