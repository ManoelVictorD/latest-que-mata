// Nucleo do latest que mata: a tag latest de dois pacotes React
// Native apontava para versao maliciosa em 27/12/2026, mesmo depois
// da remocao dos pacotes ajudantes (Kodem, atualizado em 30/12/2026,
// citando StepSecurity). Auditoria local de texto: nunca executa
// pacote, nunca consulta o registro e nunca instala nada. O estado
// da tag e o conferido na data da fonte, declarado em cada achado.
export const PACOTES_VIGIADOS = Object.freeze([
  {
    nome: "react-native-international-phone-number",
    maliciosas: ["0.11.8", "0.12.1", "0.12.2", "0.12.3"],
    ultimaSegura: "0.11.7",
    substituto: "rn-international-phone-number",
    latestEm2026_12_27: "0.12.3",
    downloads2026_12_20_a_26: 32000,
  },
  {
    nome: "react-native-country-select",
    maliciosas: ["0.3.91", "0.4.1", "0.4.2"],
    ultimaSegura: "0.4.0",
    substituto: "rn-country-select",
    latestEm2026_12_27: "0.4.2",
    downloads2026_12_20_a_26: 20000,
  },
]);

export function partesVersao(versao) {
  const m = String(versao || "").trim().replace(/^v/, "").match(/^(\d+)\.(\d+)\.(\d+)(?:-([0-9A-Za-z.-]+))?$/);
  if (!m) return null;
  return [Number(m[1]), Number(m[2]), Number(m[3])];
}

export function compararVersoes(a, b) {
  const pa = partesVersao(a);
  const pb = partesVersao(b);
  if (!pa || !pb) return null;
  for (let i = 0; i < 3; i += 1) {
    if (pa[i] !== pb[i]) return pa[i] < pb[i] ? -1 : 1;
  }
  return 0;
}

// A faixa declarada pode resolver para a versao alvo numa instalacao
// nova? Cobre exata, ^, ~, comparadores, *, x, latest, tag e ||.
// Faixa nao reconhecida devolve null: nao publicado, nunca chute.
export function faixaAlcanca(faixaBruta, alvo) {
  const faixa = String(faixaBruta || "").trim();
  if (!faixa || !partesVersao(alvo)) return null;
  if (faixa.includes("||")) {
    const resultados = faixa.split("||").map((parte) => faixaAlcanca(parte, alvo));
    if (resultados.some((r) => r === true)) return true;
    return resultados.every((r) => r === false) ? false : null;
  }
  if (/^(latest|\*|x|X)$/.test(faixa)) return true;
  if (/^[a-z][a-z0-9._-]*$/i.test(faixa) && !partesVersao(faixa)) return null;
  const comparadores = faixa.split(/\s+/).filter(Boolean);
  if (comparadores.length > 1) {
    const resultados = comparadores.map((parte) => faixaAlcanca(parte, alvo));
    if (resultados.some((r) => r === false)) return false;
    return resultados.every((r) => r === true) ? true : null;
  }
  let m = faixa.match(/^([~^])\s*v?(\d+)\.(\d+)\.(\d+)$/);
  if (m) {
    const base = `${m[2]}.${m[3]}.${m[4]}`;
    if (compararVersoes(alvo, base) < 0) return false;
    const teto = m[1] === "~"
      ? `${m[2]}.${Number(m[3]) + 1}.0`
      : Number(m[2]) > 0
        ? `${Number(m[2]) + 1}.0.0`
        : Number(m[3]) > 0
          ? `0.${Number(m[3]) + 1}.0`
          : `0.0.${Number(m[4]) + 1}`;
    return compararVersoes(alvo, teto) < 0;
  }
  m = faixa.match(/^(>=|<=|>|<|=)?\s*v?(\d+)\.(\d+)\.(\d+)$/);
  if (m) {
    const cmp = compararVersoes(alvo, `${m[2]}.${m[3]}.${m[4]}`);
    const op = m[1] || "=";
    if (op === "=") return cmp === 0;
    if (op === ">=") return cmp >= 0;
    if (op === "<=") return cmp <= 0;
    if (op === ">") return cmp > 0;
    return cmp < 0;
  }
  m = faixa.match(/^v?(\d+)(?:\.(\d+|x|X|\*))?(?:\.(x|X|\*))?$/);
  if (m) {
    const alvoPartes = partesVersao(alvo);
    if (alvoPartes[0] !== Number(m[1])) return false;
    if (m[2] && !/x|\*/i.test(m[2]) && alvoPartes[1] !== Number(m[2])) return false;
    return true;
  }
  return null;
}

function escapar(nome) {
  return nome.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

// Extrai mencoes nome@faixa, "nome": "faixa" e nome@versao do texto,
// sem executar e sem consultar registro algum.
export function mencoesDoTexto(bruto) {
  const texto = String(bruto || "");
  const mencoes = [];
  for (const pacote of PACOTES_VIGIADOS) {
    const nome = escapar(pacote.nome);
    for (const m of texto.matchAll(new RegExp(`"${nome}"\\s*:\\s*"([^"]+)"`, "g"))) {
      mencoes.push({ pacote: pacote.nome, faixa: m[1], origem: "declaracao" });
    }
    for (const m of texto.matchAll(new RegExp(`${nome}@([\\^~>=<*a-zA-Z0-9.|-]+)`, "g"))) {
      mencoes.push({ pacote: pacote.nome, faixa: m[1], origem: "mencao" });
    }
    for (const m of texto.matchAll(new RegExp(`node_modules/${nome}"[\\s\\S]{0,200}?"version"\\s*:\\s*"([^"]+)"`, "g"))) {
      mencoes.push({ pacote: pacote.nome, faixa: m[1], origem: "lockfile" });
    }
    if (!mencoes.some((x) => x.pacote === pacote.nome) && texto.includes(pacote.nome)) {
      mencoes.push({ pacote: pacote.nome, faixa: null, origem: "nome-sem-versao" });
    }
  }
  return mencoes;
}

export function auditarLatest(bruto) {
  const texto = String(bruto || "");
  const achados = [];
  for (const mencao of mencoesDoTexto(texto)) {
    const pacote = PACOTES_VIGIADOS.find((p) => p.nome === mencao.pacote);
    const faixa = mencao.faixa;
    const instaladaMaliciosa = faixa && pacote.maliciosas.includes(faixa.replace(/^v/, ""));
    const alcancaMaliciosa = faixa
      ? pacote.maliciosas.filter((v) => faixaAlcanca(faixa, v) === true)
      : [];
    const alcancaLatest = faixa ? faixaAlcanca(faixa, pacote.latestEm2026_12_27) : null;
    let veredito;
    if (instaladaMaliciosa) veredito = "versao maliciosa presente: nao instale, remova e trate a maquina como exposta";
    else if (alcancaLatest === true) veredito = "faixa resolve para a latest maliciosa conferida em 27/12/2026: instalacao nova baixa o veneno";
    else if (alcancaMaliciosa.length) veredito = "faixa alcanca versao maliciosa conhecida";
    else if (faixa && faixaAlcanca(faixa, pacote.ultimaSegura) === true && !alcancaMaliciosa.length) veredito = "faixa contida na ultima versao segura conhecida, mas o nome antigo nao recebe atualizacao";
    else veredito = "nome antigo presente sem faixa reconhecida: confira a versao resolvida antes de instalar";
    achados.push({
      ...pacote,
      faixa,
      origem: mencao.origem,
      alcancaMaliciosa,
      veredito,
      critico: Boolean(instaladaMaliciosa || alcancaLatest === true || alcancaMaliciosa.length),
      correcao: `Troque ${pacote.nome} pelo substituto mantido ${pacote.substituto} e fixe a versao exata conferida com o mantenedor. Contencao imediata sem trocar de nome: fixar ${pacote.nome}@${pacote.ultimaSegura} exato, sem ^, ~ ou latest, e instalar no CI com lockfile congelado.`,
    });
  }
  const criticos = achados.filter((a) => a.critico).length;
  return {
    achados,
    limpo: achados.length === 0,
    criticos,
    roteiro: achados.length
      ? [
          "Nao rode npm install com a faixa atual: instalacao nova resolve para a latest maliciosa conferida em 27/12/2026.",
          "Troque cada nome antigo pelo substituto mantido e fixe a versao exata; ou, como contencao, fixe a ultima versao segura conhecida sem ^, ~ ou latest.",
          "Regere o lockfile pelo registro oficial, confira integrity e instale no CI com ci ou frozen-lockfile.",
          "Se versao maliciosa instalou, trate a maquina e o CI como expostos: o preinstall obfuscado rodava na instalacao; rotacione senhas, tokens e chaves alcancaveis e considere reinstalar o sistema, conforme StepSecurity e Kodem.",
          "Varra de novo package.json e lockfiles de todos os projetos: nome antigo em qualquer faixa volta para esta lista.",
        ]
      : ["Nenhum dos dois nomes antigos neste texto. Confira tambem lockfiles de outros projetos e dependencias transitivas."],
  };
}
