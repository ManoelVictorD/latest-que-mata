# Design: Latest Que Mata

Identidade de etiqueta de herbário em verde mata: papel claro esverdeado, trilho verde profundo, título serifado e raio amplo, com o diagrama de faixas chegando ao portão como peça central. Diferente do modelo em paleta, tipografia e raio; nunca paleta Armadaine e nunca só recoloração.

## Arsenal aplicado (referência, decisão, evidência)
- Zipstack/unstract (arsenal do programa): decisão de extrair estrutura de configuração e lockfile como texto, sem executar. Evidência: extratores de package.json, lockfile JSON e texto em src/lib/auditor.js e menções em src/lib/latest.js.
- phpstan/phpstan (arsenal do programa): decisão de regra por achado com código, severidade e correção. Evidência: achados L01 em diante e C01 a C16 com correção por item na interface, no relatório e na CLI.
- SocketDev/socket-cli e SocketDev/action (arsenal do programa): decisão de análise comportamental de pacote no CI. Evidência: workflow Socket do repositório e regra de faixa que resolve para versão maliciosa, além do nome.

## Jornada da tarefa principal
Blueprint de serviço, Percurso cognitivo, Divulgação progressiva e tree testing como práticas de UX da jornada. Estados vazio, erro, carregando e sucesso, foco visível e movimento reduzido.
