#!/usr/bin/env node
/* Lint zonder afhankelijkheden: `npm run lint` draait dit script.
   Drie controles, in volgorde van zekerheid:

   1. Syntaxcheck per bestand (`node --check`). Vangt typefouten, een
      vergeten haakje, een commentaarregel die zijn // kwijt is.
   2. De testhaak `globalThis.__api` in app.js: elke naam die daar als
      shorthand staat moet als top-level declaratie bestaan. Dit is het
      contract met test/harness.js — wordt een functie hernoemd, dan faalt
      die lijst, en dat is precies de plek waar de naam hoort te staan.
   3. Top-level declaraties die nergens anders in het bestand voorkomen:
      dode functies en constanten van een eerdere ronde.

   Wat dit script NIET kan (en `node --check` ook niet): een vergeten
   `await`, een ongebruikte lokale variabele binnen een functie, een globale
   die niet bestaat. Daarvoor is een echte parser nodig; `eslint.config.js`
   staat klaar voor wie die stap wil zetten (`npm i -D eslint` + `npx
   eslint .`). Bewust geen devDependency: de app heeft nul runtime-
   afhankelijkheden en de CI doet geen install-stap, en dat is meer waard
   dan een lint die alleen na een `npm install` werkt.

   Stil bij succes (exit 0), één regel per probleem bij een fout (exit 1) —
   dezelfde conventie als `node --check`, zodat de CI-stap leesbaar blijft. */
"use strict";

const { execFileSync } = require("node:child_process");
const fs = require("node:fs");
const path = require("node:path");

const WORTEL = path.resolve(__dirname, "..");

// Alle JS-bestanden die meetellen. Bewust expliciet en niet een glob: een
// nieuw bestand toevoegen is één regel, en een per ongeluk meegeglit bestand
// (een editor-backup, een build) wordt niet stil meegelint.
const BESTANDEN = [
  "app.js",
  "eslint.config.js",
  "tools/lint.js",
  "test/harness.js",
  "test/test-cvss.js",
  "test/test-ui.js",
  "test/test-ui-export.js",
  "test/test-ui-net.js",
  "test/test-ui-taal.js",
];

const problemen = [];

// ---------- 1. syntaxcheck ----------
for (const rel of BESTANDEN) {
  const abs = path.join(WORTEL, rel);
  if (!fs.existsSync(abs)) {
    problemen.push(`${rel}: bestand ontbreekt (staat in de lijst van tools/lint.js)`);
    continue;
  }
  try {
    execFileSync(process.execPath, ["--check", abs], { stdio: "pipe" });
  } catch (e) {
    // node --check schrijft de fout naar stderr, inclusief regelnummer.
    const tekst = String((e.stderr && e.stderr.toString()) || e.message).trim();
    problemen.push(tekst.split("\n").slice(0, 4).join("\n"));
  }
}

// ---------- 2. het __api-contract ----------
// De shorthand-regels in het object zijn de namen die de suite verwacht;
// `sleutel: waarde`-regels (de testhaken) zijn functies die in het object
// zelf zijn gedefinieerd en hebben geen top-level declaratie nodig. Per
// regel wordt op komma's gesplitst: het object zet meerdere namen op één
// regel, en een token dat geen kaal identifier is (een `sleutel: waarde`,
// een pijlfunctie, een stukje code) valt vanzelf af.
function apiContract(rel) {
  const abs = path.join(WORTEL, rel);
  if (!fs.existsSync(abs)) return;
  const src = fs.readFileSync(abs, "utf8");
  const start = src.indexOf("globalThis.__api = {");
  if (start < 0) return; // geen testhaak in dit bestand
  const eind = src.indexOf("\n  };", start);
  // Commentaar binnen het object mag geen exportnaam lijken. Zonder deze
  // twee regels leest de kommasplitsing hieronder de tekst van een
  // toelichting als naam: een regel die eindigt op ", geen" levert het
  // token "geen" op, en dat is dan een ontbrekende declaratie. De
  // [^:]-guard houdt "https://..." in een string buiten schot.
  const blok = src
    .slice(start, eind < 0 ? src.length : eind)
    .replace(/\/\*[\s\S]*?\*\//g, "")
    .replace(/(^|[^:])\/\/[^\n]*/g, "$1");
  const namen = new Set();
  for (const regel of blok.split("\n")) {
    for (const token of regel.split(",")) {
      const t = token.trim();
      if (/^[A-Za-z_][\w]*$/.test(t)) namen.add(t);
    }
  }
  for (const naam of namen) {
    const gedeclareerd =
      new RegExp(`^(?:async\\s+)?function\\s+${naam}\\b`, "m").test(src) ||
      new RegExp(`^(?:const|let|var|class)\\s+${naam}\\b`, "m").test(src);
    if (!gedeclareerd) {
      problemen.push(`${rel}: __api noemt "${naam}", maar dat is geen top-level declaratie (hernoemd of verwijderd?)`);
    }
  }
}
apiContract("app.js");

// ---------- 3. ongebruikte top-level declaraties ----------
// Alleen declaraties op kolom 0 (de stijl van dit project) en alleen namen
// die precies één keer in het bestand voorkomen. Een naam die verder alleen
// in een commentaar staat telt mee als gebruik: dat is een gemiste melding,
// geen valse — de check mag niet liegen over wat hij ziet. Namen met een
// teken dat geen woordteken is (`$`) worden overgeslagen: daar is een
// woordgrens-telling niet betrouwbaar, en een gemiste melding is beter dan
// een valse.
for (const rel of BESTANDEN) {
  const abs = path.join(WORTEL, rel);
  if (!fs.existsSync(abs)) continue;
  const src = fs.readFileSync(abs, "utf8");
  const kandidaten = new Set();
  for (const m of src.matchAll(/^(?:async\s+)?function\s+([A-Za-z_][\w]*)/gm)) kandidaten.add(m[1]);
  for (const m of src.matchAll(/^(?:const|let)\s+([A-Za-z_][\w]*)\s*=/gm)) kandidaten.add(m[1]);
  for (const naam of kandidaten) {
    const aantal = (src.match(new RegExp(`\\b${naam}\\b`, "g")) || []).length;
    if (aantal <= 1) {
      problemen.push(`${rel}: "${naam}" wordt gedeclareerd maar nergens gebruikt`);
    }
  }
}

if (problemen.length) {
  console.error(problemen.join("\n"));
  process.exit(1);
}
