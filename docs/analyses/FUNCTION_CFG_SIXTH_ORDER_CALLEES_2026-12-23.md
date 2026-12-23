# REA-016 — dois thunks de importação resolvidos por símbolo e um segundo resultado negativo honesto

**Data:** 2026-12-23 · **Artefato:** `Faronics_DFS/DFStd.exe` · **SHA-256:** `2d7c171d4037660843a7e02c055679c5a26904af84d48fc8c557a67023f55c8b` · **ZIP:** `f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671` · **Issue:** [#18](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/18).

[FUNCTION_CFG_FIFTH_ORDER_CALLEES_2026-12-23.md](FUNCTION_CFG_FIFTH_ORDER_CALLEES_2026-12-23.md) deixou três alvos sem reivindicação: `0x900d7a`, `0x90104a` e `0x75dd30`. Os dois primeiros não são funções no sentido que a ferramenta de CFG decodifica — são **thunks de importação** (uma única instrução `jmp DWORD PTR ds:[endereço]` de 6 bytes, sem `ret`). Em vez de forçar uma decodificação de CFG que não se aplica, usei a ferramenta já existente `tools/rea_contract_trace.py` (funções `all_import_slots`/`resolve_iat_jump`, já usada no ciclo 6) para resolvê-los pela própria tabela de importação do PE — um resultado **mais forte** que qualquer hipótese anterior: não é mais inferência por forma de chamada, é o nome do símbolo lido diretamente do diretório de importação assinado.

## Thunks resolvidos

| Thunk VA | Bytes | DLL | Símbolo |
|---|---|---|---|
| `0x00900D7A` | `ff 25 80 67 a1 00` | `KERNEL32.DLL` | `EnterCriticalSection` |
| `0x0090104A` | `ff 25 4c 69 a1 00` | `KERNEL32.DLL` | `LeaveCriticalSection` |

Isso confirma **de forma definitiva**, não mais como hipótese, a leitura de `FUN_0076ADAC`/`FUN_0076ADBC` em `docs/contracts/rea016_fifth_order_callees.json`: são, respectivamente, o wrapper de aquisição e de liberação de uma seção crítica do Win32, chamados no início e em todo caminho de saída de `FUN_0076A8CC`.

## FUN_0075DD30 — segundo resultado negativo, não decodificado

A desmontagem manual identifica esta função, com alta confiança, como a implementação clássica e **publicamente documentada** do `System.FillChar`/`FillWord` do runtime Borland/Delphi: um laço de armazenamento em blocos via FPU x87 (`fld`/`fst QWORD`, um único desvio retroativo genuíno) para contagens de 32 bytes ou mais, caindo para contagens menores em um `switch` computado ao estilo Duff's device (`lea edx,[edx*2+0x75ddca]; jmp edx`) dentro de uma sequência desenrolada de gravações de palavra de 16 bits.

Rodando `tools/rea_function_cfg.py` nessa janela (`--entry 0x75dd30 --stop 0x75ddcb`): **54 instruções decodificadas, apenas 33 alcançáveis, 21 inalcançáveis**, por causa do salto indireto computado em `0x75dd8a`. Isso não atinge a barra que toda função "limpa" deste repositório atinge, a mesma que `FUN_00761384` já não atingiu em `docs/contracts/rea016_fourth_order_callees.json`. **Não foi adicionada** a `docs/coverage/scope.json` como `decoded_interval`; é registrada como um segundo `not_decoded` honesto em `docs/contracts/rea016_sixth_order_callees.json`, desta vez com identificação de padrão de alta confiança apesar da limitação da ferramenta.

## O que isso NÃO estabelece

- Os dois thunks resolvidos não são "funções decodificadas" no sentido de CFG — são instruções de desvio indireto únicas, com significado estabelecido pela tabela de importação, não por decomposição de blocos básicos.
- Identidade símbolo-exata de `FUN_0075DD30` (FillChar vs FillWord vs implementação compartilhada) permanece hipótese, apesar da alta confiança de padrão.
- Qualquer ligação com `DeviceIoControl`, drivers ou licenciamento: todo este grupo continua no mesmo caminho de fallback de horário local já descrito em [REA015_KEY_INPUT_2026-10-29.md](../coverage/REA015_KEY_INPUT_2026-10-29.md).
- Qualquer fechamento de REA-016: o denominador de bytes executáveis do PE principal (5.246.976 bytes) continua, em sua esmagadora maioria, fora de qualquer janela decodificada ou thunk resolvido.
- Esta cadeia de chamadas específica (originada em `FUN_0076AEE4`, REA-015/K) agora termina sem novos alvos de chamada direta sem reivindicação: os três alvos deste ciclo foram todos resolvidos ou honestamente relatados como não decodificáveis por esta ferramenta.

## Reproduzir

```bash
python -m unittest discover -s tests -v
python3 -c "
import sys, zipfile
sys.path.insert(0, '.')
from tools.rea_structural import PEView
from tools.rea_contract_trace import all_import_slots, resolve_iat_jump
with zipfile.ZipFile('userfreezer.zip') as z:
    data = z.read('Faronics_DFS/DFStd.exe')
view = PEView(data)
slots = all_import_slots(view)
for va in (0x900d7a, 0x90104a):
    print(hex(va), resolve_iat_jump(view, va, slots))
"
# Resultado negativo (não decodificado, salto indireto):
python -m tools.rea_function_cfg --archive userfreezer.zip --entry 0x75dd30 --stop 0x75ddcb --json cfg_75dd30_NEGATIVE.json
```
