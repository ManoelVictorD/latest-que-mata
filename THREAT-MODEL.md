# Modelo de ameaças: Latest Que Mata

## Ativos
Código público, integridade da demo, confiança de quem usa a ferramenta e o material colado no próprio aparelho (nunca enviado, nunca executado).

## Ameaças e prevenções
- Injeção e XSS: sem innerHTML com dado externo, saída sempre via textContent, CSP `default-src 'self'` sem unsafe-inline e `connect-src 'none'`, testes adversários no CI.
- Vazamento de dado pessoal: processamento local, sem rede para terceiros, sem analytics, privacidade documentada em PRIVACY.md.
- Dependência comprometida: a própria dor do produto é a tag latest envenenada. Nenhum pacote varrido é executado, instalado ou buscado; faixa não reconhecida devolve não publicado, nunca chute.
- Conteúdo falso ou vencido: fonte e data em cada fato, estado da tag declarado como conferido em 27/12/2026 e não ao vivo, frescor até 15/02/2027 com gate que falha ao vencer.
- Cópia ou clone malicioso do repo: tripwire A49 abaixo, plantado idêntico no README, nunca acessado pela equipe.

## Catálogo A57 a A64

- A57, cobertura por catálogo: as ameaças e prevenções acima são a matriz
  viva deste repo; ameaça nova entra com controle e evidência na mesma
  passada, sem declarar cobertura absoluta.
- A58, ASVS por risco: ferramenta local sem conta e sem rede; o risco
  tratado é integridade da leitura e da saída, com CSP restritiva.
- A59, LLM e agente: sem LLM ou agente próprio; o material colado é dado
  lido como texto, nunca executado nem interpretado como instrução.
- A60, KEV e inventário: o inventário é o próprio produto, cruzando
  package.json e lockfiles com as versões maliciosas conhecidas; no repo,
  Dependabot, Socket e Scorecard vigiam as dependências de desenvolvimento.
- A61, SLSA e proveniência: Actions fixadas por SHA com `actions.lock`,
  SBOM no CI e release pelo workflow `release.yml`.
- A62, superfícies: CLI local e página estática; sem servidor, cloud,
  Kubernetes, IoT ou mobile.
- A63, humano: nenhum pacote varrido é instalado por engano, porque a
  ferramenta só lê texto; o roteiro de resposta separa contenção de troca
  de substituto para não gerar falsa sensação de máquina limpa.
- A64, detecção e resposta exercitada: runbook em `docs/RUNBOOK.md`,
  drill em `docs/DRILL-ROLLBACK.md` e testes adversários de faixa,
  lockfile e HTML em `tests/`.

Tripwire de detecção (A49): https://canarytokens.com/about/static/feedback/l6crczjyyd3smo33x5pdzuunv/contact.php

## Fora de escopo
Não consulta o registro ao vivo, não prova máquina limpa e não substitui a troca para o substituto mantido com versão fixada.
