# Governança do trabalho agêntico

## Escopo

Aplicação documental inicial das regras do pacote governado v1.0.0, adaptada ao CI já existente neste repositório. Esta regra não instala hooks nativos nem afirma que eles estejam ativos.

- Uma issue por ciclo; branch isolada, PR, revisão independente e autorização explícita do mantenedor antes do merge.
- Priorizar estabilidade do CI, issues antigas e trabalhos que não dependam de laboratório.
- Não editar, remover, pular ou relaxar testes para mascarar falhas. Mudanças justificadas em testes exigem motivo registrado no PR e revisão.
- Separar fatos observados, inferências e pendências. Não elevar porcentagens ou emitir certificados sem as evidências exigidas.
- Limitar o trabalho a testes autorizados, compatibilidade, documentação, proveniência de artefatos e implementações independentes. Não publicar binários proprietários, dados sensíveis ou métodos de contorno da proteção.
- Não presumir equivalência funcional ou compatibilidade Windows com base em testes Python.

## Gate de encerramento

Em um clone completo e ambiente autorizado, executar a mesma validação do workflow CI, sem alterar a suíte:

```sh
python -m compileall -q tools tests
python -m unittest discover -s tests -v
python -m tools.rea_progress --check
python -m tools.rea_coverage --check
python -m tools.rea_certification --check
```

A matriz de CI (Python 3.8 e 3.12) também deve passar. Se não houver ambiente para a execução local, registrar o motivo e aguardar o resultado do CI. Se qualquer gate falhar, o PR permanece não aprovado e nenhuma issue relacionada é encerrada por conta desse trabalho.

## Registro obrigatório da entrega

Issue, commit, arquivos alterados, comandos e resultados reais (incluindo falhas), limitações, evidências, revisão independente e situação do aceite. A aprovação do mantenedor não substitui evidência ausente. As questões de laboratório permanecem abertas até validação real.

## Coerência entre GitHub e estado técnico

- Antes de encerrar uma issue por conclusão técnica, conferir o estado do marco
  correspondente em `docs/progress/tasks.json` e as evidências de aceite. Registrar
  no comentário de encerramento o commit, PR, validações e limitações.
- Um encerramento administrativo (duplicidade, escopo adiado ou decisão do
  mantenedor) deve ter motivo explícito, referência ao acompanhamento restante e
  não pode promover uma tarefa técnica para `done`.
- Se o GitHub e o manifesto divergirem, registrar a divergência e a decisão
  pendente em uma issue de reconciliação. Não reabrir ou alterar os marcos
  automaticamente, não inventar evidências e não elevar métricas de cobertura.
- O manifesto e os portões de certificação continuam sendo as fontes de estado
  técnico; o estado da issue isoladamente não comprova equivalência ou
  compatibilidade.
