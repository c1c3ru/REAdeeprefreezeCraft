# Regras de desenvolvimento — REAdeeprefreezeCraft

Este arquivo é local a este repositório e prevalece, aqui, sobre qualquer
`CLAUDE.md` herdado de um diretório ancestral (ex.: `/home/c1c3ru/CLAUDE.md`,
que documenta o projeto **avtrwolrdcraft** — um repositório diferente, com
layout e venv próprios). As regras gerais de objetivo, estratégia, qualidade,
gestão de falhas, conclusão e limites desse arquivo global continuam válidas;
apenas os comandos de verificação abaixo são específicos deste repositório.

## Comandos de verificação (REAdeeprefreezeCraft)

Requisito: **Python 3.8+**, sem dependências de terceiros — o `python3`/`python`
do sistema funciona diretamente, não há venv própria neste repositório. Para
`rea_cfg.py`, `rea_function_cfg.py` e `rea_contract_trace.py` é necessário
**GNU binutils (`objdump`)**. Fontes: `README.md` ("Executar localmente"),
`AGENTS.md` ("Gate de encerramento") e `.github/workflows/ci.yml`.

- Testes (suíte completa — roda em segundos, não em minutos; pode ser
  executada inteira sem problema):
  `python -m unittest discover -s tests -v`
- Testes de um único arquivo (quando só a mudança local interessa):
  `python -m unittest discover -s tests -p 'test_<nome>.py'`
- Compilação/sintaxe: `python -m compileall -q tools tests`
- Verificações próprias do projeto (gates de progresso/cobertura/certificação):
  `python -m tools.rea_progress --check`
  `python -m tools.rea_coverage --check`
  `python -m tools.rea_certification --check`
- Lint/análise estática: não há lint automatizado configurado (sem
  flake8/pylint/ruff).
- Este repositório não tem build de cliente Unity nem APK — essa seção do
  CLAUDE.md global não se aplica aqui.

## Correção registrada

Três agentes independentes relataram, de forma convergente, que o comando de
teste do `CLAUDE.md` global (`tools/venv/bin/python3 -m unittest discover -s
tools ...`) não existe neste repositório e retorna "Ran 0 tests" — ele pertence
ao avtrwolrdcraft. Este arquivo corrige a referência para este repositório.
