# REA-009 — Recibo de evidência de proveniência e assinatura

**Issue:** [#11](https://github.com/c1c3ru/REAdeeprefreezeCraft/issues/11).

**Estado deste documento:** modelo não preenchido. Nenhum driver real, assinatura,
carregamento ou teste Windows foi verificado por este documento.

## Finalidade e limites

Padronizar o registro de resultados obtidos por operador autorizado, em laboratório
isolado, para artefatos legitimamente disponíveis. Usar em conjunto com
[REA009_DRIVER_PROVENANCE.md](REA009_DRIVER_PROVENANCE.md) e a
[matriz Windows 7](../WINDOWS7_LAB.md).

A presença de nome, arquivo, certificado, assinatura verificável e carregamento
observado são evidências distintas. Não usar uma como substituta de outra.
Não alterar drivers, configurações de segurança, política de assinatura,
licenciamento nem proteção de disco. Não publicar binários, catálogos,
identificadores de licença, chaves ou capturas privadas.

## Identificação do lote (preencher uma vez)

| Campo | Valor observado ou N/D |
|---|---|
| Identificador do lote | N/D |
| Data/hora UTC da coleta | N/D |
| Versão declarada do produto | N/D |
| SHA-256 do artefato de referência | N/D |
| Origem autorizada e referência privada | N/D |
| Identificador do operador autorizado | N/D |
| Ambiente de teste e snapshot inicial | N/D |
| Versão/build/arquitetura do Windows | N/D |
| Estado de atualizações e política de assinatura | N/D |
| Ferramenta de verificação e versão | N/D |

Criar lotes separados para x86 e x64. N/D significa não disponível ou não
observado; não equivale a aprovação. Descrever a origem da evidência sem expor
caminhos privados, nomes pessoais ou credenciais.

## Registro individual (repetir para cada artefato autorizado)

| Campo | Valor observado ou N/D |
|---|---|
| Identificador do registro | N/D |
| Nome declarado do arquivo | N/D |
| Classe de evidência | não observado |
| Referência privada da origem | N/D |
| SHA-256 do arquivo completo | N/D |
| Tamanho em bytes | N/D |
| Arquitetura PE observada | N/D |
| Versão observada do arquivo | N/D |
| Tipo de assinatura (embutida, catálogo, indeterminado) | N/D |
| SHA-256 do catálogo, se aplicável | N/D |
| Resultado observado da verificação criptográfica | não verificado |
| Resultado observado da cadeia de confiança | não verificado |
| Resultado observado do carimbo temporal | não verificado |
| Resultado observado da política de assinatura de driver | não verificado |
| Resultado bruto/código de saída ou referência sanitizada | N/D |
| SHA-256 do registro bruto preservado privadamente | N/D |
| Carregamento observado no ambiente autorizado | não observado |
| Conclusão e limitações | pendente |

## Classes e regras para revisão

- **Somente referência:** nome ou metadado encontrado; não constitui um binário.
- **Arquivo identificado:** artefato completo apresentado pelo operador com
  origem, hash, tamanho e arquitetura documentados; não implica assinatura válida.
- **Assinatura verificada:** resultado explícito de verificação, associado ao
  hash do arquivo, ferramenta, cenário, cadeia e política aplicável. Resultado
  indeterminado, falho ou não executado não autoriza esta classificação.
- **Carregamento observado:** evidência de execução legítima em VM associada
  ao mesmo artefato e arquitetura. Não implica equivalência funcional.

Não promover classe por presença de uma tabela de certificados, duplicação de
nomes, ausência de mensagens de erro ou resultado obtido em outra arquitetura.
Preservar falhas e resultados inconclusivos. A ausência de observação não prova
ausência de um componente.

## Consolidação da revisão independente

- [ ] Origem autorizada e vínculo com a versão de referência verificáveis.
- [ ] Referências textuais separadas de arquivos completos.
- [ ] Hash e arquitetura vinculados aos registros individuais.
- [ ] Resultado de verificação, cadeia, carimbo e política registrados; resultados
      inconclusivos mantidos como pendentes.
- [ ] Lotes x86 e x64 independentes, sem reutilizar evidência de uma arquitetura.
- [ ] Evidência de carregamento separada da assinatura.
- [ ] Nenhum material proprietário ou dado privado foi publicado.
- [ ] Revisão independente registrada com data, identificador, decisão e limites.

**Decisão do revisor:** pendente.

Este modelo documenta critérios de coleta e aceite; não altera o manifesto de
cobertura nem os gates de certificação. A issue #11 permanece aberta até
apresentação e revisão das evidências reais exigidas.
