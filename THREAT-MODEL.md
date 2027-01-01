# Modelo de ameaças: Latest Que Mata

## Ativos
Código público, integridade da demo, confiança de quem usa a ferramenta e o material colado no próprio aparelho (nunca enviado, nunca executado).

## Ameaças e prevenções
- Injeção e XSS: sem innerHTML com dado externo, saída sempre via textContent, CSP `default-src 'self'` sem unsafe-inline e `connect-src 'none'`, testes adversários no CI.
- Vazamento de dado pessoal: processamento local, sem rede para terceiros, sem analytics, privacidade documentada em PRIVACY.md.
- Dependência comprometida: a própria dor do produto é a tag latest envenenada. Nenhum pacote varrido é executado, instalado ou buscado; faixa não reconhecida devolve não publicado, nunca chute.
- Conteúdo falso ou vencido: fonte e data em cada fato, estado da tag declarado como conferido em 27/12/2026 e não ao vivo, frescor até 15/02/2027 com gate que falha ao vencer.
- Cópia ou clone malicioso do repo: tripwire A49 abaixo, plantado idêntico no README, nunca acessado pela equipe.

Tripwire de detecção (A49): https://canarytokens.com/about/static/feedback/l6crczjyyd3smo33x5pdzuunv/contact.php

## Fora de escopo
Não consulta o registro ao vivo, não prova máquina limpa e não substitui a troca para o substituto mantido com versão fixada.
