# REA-015/V — layout de registros do `TranslationData` interno do TsiLang

**Checkpoint:** 2026-12-23 · **Issue:** [#17](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/17)

**Recurso analisado:** o mesmo de [REA015_U_TSILANG_STREAM.md](REA015_U_TSILANG_STREAM.md) — `Faronics_DFS/DFStd.exe::BINARY/STD_INSTALL_SIB/4105`, SHA-256 `791d980f9f329d37d1abab02e334208991c68c162b086b68bbe975d73e1c74f3`.

## O que muda em relação ao checkpoint anterior

[REA015_U_TSILANG_STREAM.md](REA015_U_TSILANG_STREAM.md) decodificou o contêiner externo (índice + 3 objetos `TPF0`) e isolou o blob `TranslationData` de cada formulário apenas por **tamanho e SHA-256**, deixando explicitamente como desconhecido o "mapeamento campo a campo" interno. Este ciclo fecha essa lacuna: `tools/rea_tsilang_stream.py` ganha `parse_translation_data()`, que decodifica **o layout de registros** de cada blob — sem nunca ler, armazenar ou imprimir o texto traduzido em si.

## Formato do layout interno (confirmado para os 3 formulários, zero erros)

Cada blob `TranslationData` é uma sequência de linhas UTF-16LE terminadas por `\r\n`, de dois tipos:

1. **Cabeçalho de seção** (1 campo, sem delimitador): um nome fixo do próprio esquema do TsiLang. Os mesmos **9 nomes, na mesma ordem exata**, aparecem nos 3 formulários: `stCaptions_Unicode`, `stHints_Unicode`, `stDisplayLabels_Unicode`, `stFonts_Unicode`, `stMultiLines_Unicode`, `stStrings_Unicode`, `stOtherStrings_Unicode`, `stCollections_Unicode`, `stCharSets_Unicode`. Isso confirma que é um esquema genérico do contêiner TsiLang, não algo específico de cada formulário.
2. **Registro de dados** (`NumOfLanguages + 2` campos separados pelo byte de `LangDelim`, que vale `1`): `<nome>` + um valor por idioma declarado + um campo final vazio (resultado do delimitador final antes do `\r\n`). O `<nome>` é um identificador estrutural Delphi (nome de controle/propriedade, ex. `lblEmailMe`, `ButtonCancel`, `CheckBoxEnableCloud`) — símbolo, não texto comercial traduzido.

Rodando `parse_translation_data` contra o recurso pinado real: **os 3 formulários decodificam com zero erros de layout**, confirmando a hipótese com evidência, não suposição.

| Formulário | Seções | Registros por seção (ordem fixa acima) |
|---|---:|---|
| TFormEmail | 9 | 4, 0, 0, 6, 0, 7, 0, 0, 6 |
| TFormMain | 9 | 62, 0, 0, 76, 4, 87, 5, 0, 76 |
| TFormShowMessage | 9 | 4, 0, 0, 1, 0, 5, 0, 0, 1 |

Uma seção com 0 registros está presente (como cabeçalho) mas vazia para aquele formulário — nenhum dos 3 formulários usa `stHints_Unicode`, `stDisplayLabels_Unicode` nem `stCollections_Unicode`.

## O que isso NÃO lê

Para cada registro, apenas o **comprimento em unidades de código UTF-16LE** de cada valor por idioma é capturado (`value_lengths`), nunca o conteúdo. O teste `test_sections_and_records_are_recovered_without_the_literal_text` em `tests/test_rea_tsilang_stream.py` verifica isso formalmente: o texto sintético de teste nunca aparece em `str(resultado)`. Isso preserva integralmente a política já estabelecida em REA015/U: nenhuma string de interface comercial da Faronics é lida, armazenada ou publicada por esta ferramenta.

## Integração com `parse_stream`

`parse_stream()` agora tenta `parse_translation_data()` para cada formulário automaticamente (usando as propriedades já decodificadas `NumOfLanguages`/`LangDelim`), anexando o resultado em `translation_data_structure`. Seguindo a mesma disciplina de "resultado negativo honesto" já usada na cadeia de CFG do REA-016: se o layout não bater (hipótese testada e não confirmada para algum recurso futuro), o erro é capturado e anexado em `translation_data_structure_error` **sem** derrubar a decodificação do contêiner externo, que continua byte-exata e obrigatória.

## O que permanece por validar

- O conteúdo literal de cada valor traduzido continua, por política, nunca lido — isto não é uma lacuna estrutural, é um limite deliberado.
- Por que certos registros (ex. seção `stFonts_Unicode` em `TFormEmail`) têm comprimento idêntico (`6`) em 5 dos 7 idiomas e `0` nos 2 últimos não foi investigado — consistente com nomes de fonte fixos e ausentes para alguns idiomas, mas não confirmado além da hipótese estrutural.
- Papel exato de `index_value` (herdado de REA015/U) continua em aberto.

## Reproduzir

```bash
python -m unittest tests.test_rea_tsilang_stream -v
python -m tools.rea_tsilang_stream --archive /caminho/para/userfreezer.zip --json rea015_v_tsilang.json
```

A amostra comercial (`userfreezer.zip`) não é incluída no repositório; a execução com `--archive` é apenas local.
