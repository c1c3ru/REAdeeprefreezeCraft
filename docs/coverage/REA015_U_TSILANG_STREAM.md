# REA-015/U — decodificação estrutural do stream TsiLang SIB

**Checkpoint:** 2026-12-23 · **Issue:** [#17](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/17)

**Recurso analisado:** `Faronics_DFS/DFStd.exe::BINARY/STD_INSTALL_SIB/4105`, **152.243 bytes**, SHA-256 `791d980f9f329d37d1abab02e334208991c68c162b086b68bbe975d73e1c74f3`. Amostra original `userfreezer.zip` SHA-256 `f2e1a70e3becff235c886c6092d3d8a5928404bbe43f9c0c6360e428daa64671`.

## O que muda em relação ao checkpoint anterior

[REA015_RECURSIVE_DISCOVERY.md](REA015_RECURSIVE_DISCOVERY.md) identificava este recurso apenas pelo cabeçalho exato (`SIB file: TsiLang binary translation data`) e por três rótulos de idioma encontrados por busca de substring, sem decodificar nenhum registro interno. Este ciclo acrescenta um decodificador estrutural limitado (`tools/rea_tsilang_stream.py`) que contabiliza **100% dos bytes do recurso**, sem decodificar o texto localizado em si.

## Formato identificado

O contêiner "SIB" não é um segredo proprietário da Faronics ou do TsiLang: depois do cabeçalho e de um índice plano, o corpo é uma sequência de objetos no formato **público** de serialização binária de componentes VCL da Borland/Embarcadero (`TReader`/`TWriter`, assinatura `TPF0`, documentado em `Classes.pas` e reimplementado por diversas ferramentas de terceiros para o formato DFM). Nenhuma engenharia reversa do mecanismo de proteção, driver ou licenciamento está envolvida; o recurso é dado de localização de interface.

Estrutura observada e validada byte a byte:

1. Cabeçalho fixo de 42 bytes (`SIB file: TsiLang binary translation data\x00`).
2. Um índice plano: `count:uint32`, seguido de `count` entradas `(nome_len:uint16, nome, valor:uint32)`. Na amostra, `count = 3` com os nomes `TFormEmail`, `TFormMain`, `TFormShowMessage`.
3. `count` objetos `TPF0` consecutivos, cada um uma instância da classe `TsiLangLinked` (nome de instância vazio), com exatamente as mesmas **8 propriedades** na mesma ordem: `Version`, `StringsTypes.Strings`, `NumOfLanguages`, `LangDelim`, `LangNames.Strings`, `Language`, `ExcludedProperties.Strings`, `TranslationData`.
4. Um terminador final de 2 bytes `\x00\x00` após o último objeto.

O campo `valor:uint32` de cada entrada do índice **não corresponde** ao tamanho em bytes do objeto `TPF0` associado (testado e refutado: 99, 12.523 e 148.549 não batem com nenhum comprimento de stream observado). Seu papel semântico permanece **a validar**; não é tratado como limite de objeto em nenhum lugar do parser.

| Formulário (índice) | Classe do objeto | Propriedades | Bytes de `TranslationData` | SHA-256 de `TranslationData` |
|---|---|---:|---:|---|
| TFormEmail | TsiLangLinked | 8 | 11.768 | `a5cdde4e147e0d3deaa99d4efa39d6b5c741915c56f5f3a50f623763376bca37` |
| TFormMain | TsiLangLinked | 8 | 135.370 | `3456678e07216c0876c2c51413433d9988eab2e773864cd91c13735d48d08454` |
| TFormShowMessage | TsiLangLinked | 8 | 3.036 | `963b329067e954fab831b482fe4ae30eb0087e6c7142b57fb7cfc004010c115c` |

Soma: 42 + 4 + 53 (índice) + (bytes dos 3 objetos `TPF0`) + 2 (terminador) = **152.243 bytes**, exatamente o tamanho do recurso. `tools/rea_tsilang_stream.py --archive` reporta `"fully_consumed": true` e falha (`TsiLangError`) caso sobre ou falte qualquer byte, incluindo o terminador.

## O que permanece por validar

- O conteúdo de `TranslationData` (um blob binário por formulário) contém texto UTF-16LE delimitado por `\x01` e `\r\n`, compatível com 7 idiomas declarados em `LangNames.Strings` (`ENGLISH`, `JAPANESE`, `GERMAN`, `SPANISH`, `FRENCH`, `CHINESE_SIMPLIFIED`, `PORTUGUESE`) — mas o mapeamento campo a campo (qual trecho pertence a qual chave/idioma) **não foi decodificado** nesta etapa, e o texto literal (string de produto da Faronics) não é lido, armazenado nem publicado por esta ferramenta.
- O papel exato do `valor:uint32` de cada entrada do índice.

## Ferramenta

`tools/rea_tsilang_stream.py` implementa um leitor limitado (profundidade, itens de lista e tamanho de binário todos com teto) da gramática pública `TReader`/`TWriter`, reutilizável por `tools/rea_recursive_inventory.py` para decidir `records_parsed` a partir de uma decodificação real e verificada, não de uma suposição. Testes sintéticos em `tests/test_rea_tsilang_stream.py` cobrem o caminho de sucesso e as rejeições (cabeçalho ausente, terminador incorreto, bytes residuais, truncamento, tamanho de binário acima do limite, tipo de valor desconhecido, propriedade duplicada).

```bash
python -m unittest tests.test_rea_tsilang_stream -v
python -m tools.rea_tsilang_stream --archive /caminho/para/userfreezer.zip --json rea015_u_tsilang.json
```

A amostra comercial (`userfreezer.zip`) não é incluída no repositório; a execução com `--archive` é apenas local.
