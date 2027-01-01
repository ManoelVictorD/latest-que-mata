import test from "node:test";
import assert from "node:assert/strict";
import { PACOTES_VIGIADOS, auditarLatest, compararVersoes, faixaAlcanca } from "../src/lib/latest.js";

test("dois pacotes vigiados com latest maliciosa de 27/12/2026", () => {
  assert.equal(PACOTES_VIGIADOS.length, 2);
  assert.equal(PACOTES_VIGIADOS[0].latestEm2026_12_27, "0.12.3");
  assert.equal(PACOTES_VIGIADOS[1].latestEm2026_12_27, "0.4.2");
});

test("compararVersoes ordena e recusa formato invalido", () => {
  assert.equal(compararVersoes("0.12.3", "0.11.7"), 1);
  assert.equal(compararVersoes("0.4.0", "0.4.0"), 0);
  assert.equal(compararVersoes("latest", "0.4.0"), null);
});

test("faixaAlcanca cobre latest, estrela, ^, ~, comparadores e exata", () => {
  assert.equal(faixaAlcanca("latest", "0.12.3"), true);
  assert.equal(faixaAlcanca("*", "0.12.3"), true);
  assert.equal(faixaAlcanca("^0.11.7", "0.12.3"), false);
  assert.equal(faixaAlcanca("^0.11.7", "0.11.8"), true);
  assert.equal(faixaAlcanca("^0.12.0", "0.12.3"), true);
  assert.equal(faixaAlcanca("~0.11.7", "0.12.3"), false);
  assert.equal(faixaAlcanca("0.11.7", "0.12.3"), false);
  assert.equal(faixaAlcanca(">=0.11.0 <0.12.0", "0.12.3"), false);
  assert.equal(faixaAlcanca("^0.3.0 || ^0.4.0", "0.4.2"), true);
  assert.equal(faixaAlcanca("beta", "0.4.2"), null);
});

test("package.json com ^ acusa resolucao para a latest maliciosa", () => {
  const r = auditarLatest(JSON.stringify({
    dependencies: { "react-native-international-phone-number": "^0.12.0" },
  }));
  assert.equal(r.criticos, 1);
  assert.match(r.achados[0].veredito, /latest maliciosa/);
  assert.match(r.achados[0].correcao, /rn-international-phone-number/);
});

test("lockfile com versao maliciosa instalada e critico", () => {
  const r = auditarLatest(JSON.stringify({
    packages: {
      "node_modules/react-native-country-select": { version: "0.4.2" },
    },
  }));
  assert.equal(r.criticos, 1);
  assert.match(r.achados[0].veredito, /versao maliciosa presente/);
});

test("versao segura fixada nao e critica, mas nome antigo avisa", () => {
  const r = auditarLatest(JSON.stringify({
    dependencies: { "react-native-country-select": "0.4.0" },
  }));
  assert.equal(r.criticos, 0);
  assert.match(r.achados[0].veredito, /ultima versao segura/);
});

test("texto sem os nomes fica limpo sem prometer maquina limpa", () => {
  const r = auditarLatest(JSON.stringify({ dependencies: { react: "19.2.1" } }));
  assert.equal(r.limpo, true);
  assert.match(r.roteiro[0], /transitivas/);
});

test("faixas parciais, nome sem versao e mencao solta", () => {
  assert.equal(faixaAlcanca("0.12.x", "0.12.3"), true);
  assert.equal(faixaAlcanca("0.11.x", "0.12.3"), false);
  assert.equal(faixaAlcanca("1.x", "0.12.3"), false);
  assert.equal(faixaAlcanca("0", "0.12.3"), true);
  assert.equal(faixaAlcanca("git+https://exemplo.invalid/x.git", "0.12.3"), null);
  const solto = auditarLatest("instalei react-native-country-select@0.4.2 ontem");
  assert.equal(solto.criticos, 1);
  const semVersao = auditarLatest("o projeto usa react-native-country-select ainda");
  assert.equal(semVersao.achados.length, 1);
  assert.equal(semVersao.criticos, 0);
  assert.match(semVersao.achados[0].veredito, /sem faixa reconhecida/);
});
