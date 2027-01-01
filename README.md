# Latest Que Mata

Automação local que cruza package.json e lockfiles com os dois nomes cuja tag `latest` apontava para versão maliciosa em 27/12/2026, aponta a faixa que resolve para o veneno, o substituto mantido e a fixação exata, sem executar pacote algum. CLI incluída para travar o CI.

**Demo:** https://manoelvictord.github.io/latest-que-mata/

## A dor

Remover o pacote ajudante não basta quando a tag `latest` continua entregando a versão maliciosa a quem instala hoje.

Fonte e data: Kodem, atualizado em 30/12/2026, citando StepSecurity. Em 27/12/2026, `latest` apontava para `react-native-international-phone-number@0.12.3` e `react-native-country-select@0.4.2`, versões maliciosas, com cerca de 32 mil e 20 mil downloads entre 20 e 26/12/2026. Versões maliciosas: 0.11.8, 0.12.1, 0.12.2 e 0.12.3 do primeiro; 0.3.91, 0.4.1 e 0.4.2 do segundo. Últimas seguras conhecidas: 0.11.7 e 0.4.0. Substitutos mantidos: `rn-international-phone-number` e `rn-country-select`.

## O que faz

- Lê package.json, package-lock.json, yarn.lock e HTML como texto, sem rede e sem executar pacote.
- Avalia a faixa declarada (exata, `^`, `~`, comparadores, `*`, `latest`, `||`) e diz se uma instalação nova resolve para a latest maliciosa conferida em 27/12/2026 ou para outra versão maliciosa conhecida.
- Aponta substituto mantido e fixação exata de contenção, com roteiro de resposta se a versão maliciosa instalou.
- CLI com código de saída para CI: 2 quando faixa ou versão alcança o veneno.
- Higiene de instalação junto: integridade no lockfile, origem fora do registro e dependência sem fixação.

## Como usar

Abra a demo, cole o package.json ou o lockfile e leia os achados antes de rodar `npm install`. No CI: `latest-que-mata package.json` e trate código de saída 2 como bloqueio.

## Limites honestos

O estado da tag é o conferido em 27/12/2026, não ao vivo: a ferramenta não consulta o registro, por desenho. Não prova que a máquina esteja limpa. Se versão maliciosa instalou, o preinstall obfuscado rodava na instalação: rotacione senhas, tokens e chaves alcançáveis e considere reinstalar o sistema, conforme StepSecurity e Kodem.

Ferramenta educativa e gratuita, sem vínculo com empresa citada. Não coleta dados, não pede senha e não substitui orientação profissional do caso concreto. Fatos conferidos em 01/01/2027; frescor dos dados até 15/02/2027, com gate que falha ao vencer.

## Segurança

Baseline de segurança do programa aplicada integralmente: CSP restritiva, sem innerHTML com dado externo, testes unitários, fuzz, mutação dirigida, gate visual com console silencioso e axe, CodeQL, Semgrep, gitleaks, trufflehog, Scorecard, SBOM e proteção da branch main com checks obrigatórios. Modelo de ameaças em `THREAT-MODEL.md`.

Tripwire de detecção (A49): https://canarytokens.com/about/static/feedback/l6crczjyyd3smo33x5pdzuunv/contact.php

## Licença

MIT. Autor: Manoel Victor Duarte.

Matriz de testes: docs/MATRIZ-TESTES.md
