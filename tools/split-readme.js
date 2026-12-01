#!/usr/bin/env node
/* Eenmalige split van README.md naar docs/ (V8, 1 december 2026).

   README.md was 75 kB in één bestand: vier PDF-routes, drie taalkeuzes, de
   CSP, de datapipelines en de bugfix-historie stonden op één pagina. Dit
   script verhuist de secties naar vijf docs-bestanden en laat in README.md
   alleen over: de inleiding, "Gebruik", een index en "Bestanden".

   Waarom een script en geen handwerk: de tekst moet byte-voor-byte
   verhuizen. Elke regel wordt ongewijzigd overgeschreven; alleen de
   koppen van de nieuwe bestanden worden toegevoegd. Het script weigert te
   draaien als een verwachte sectiekop ontbreekt, zodat een half gesplitste
   README niet stilzwijgend het resultaat wordt.

   Gebruik:  node tools/split-readme.js
   Daarna is dit bestand klaar en mag het weg; het is geen onderdeel van de
   app en staat niet in de lint- of testroute. */

"use strict";

const fs = require("fs");
const path = require("path");

const WORTEL = path.join(__dirname, "..");
const README = path.join(WORTEL, "README.md");

// Doelbestand -> de sectiekoppen (exact, zonder "## ") die erheen gaan.
// De volgorde hieronder is de volgorde in het doelbestand.
const GROEPEN = [
  [
    "docs/gebruik.md",
    "Gebruik van de app: velden, staat en geschiedenis",
    [
      "Velden onthouden (LocalStorage)",
      "Live-herbouw, staatsherstel en deellink",
      "CVE-fetchcache",
      "Bewerkbare raw-markdown en geschiedenis",
    ],
  ],
  [
    "docs/databronnen.md",
    "Databronnen en de gegenereerde brief",
    [
      "Template (briefstructuur)",
      "Automatisch gevulde velden",
      "Datapipelines",
      "Misbruikstatus: CISA KEV en SSVC",
      "EPSS: exploitkans (FIRST)",
      "Distributeurtrackers",
    ],
  ],
  [
    "docs/export.md",
    "Export: PDF, print en beeld",
    [
      "PDF-export (jsPDF-download, printdialoog als terugval)",
      "paged.js in de printdialoog (pixel-perfecte HTML-layout, derde externe bron)",
      "PDF met opmaak (html2canvas-pro, tweede externe bron)",
      "Stroomschema-afbidding (optioneel beeld onder de adviezen)",
      "Disclaimer via bestand",
    ],
  ],
  [
    "docs/beveiliging.md",
    "Beveiliging en toegankelijkheid",
    ["Beveiliging (CSP, SRI en linkvalidatie)", "Toegankelijkheid en API-sleutel"],
  ],
  [
    "docs/ontwikkeling.md",
    "Ontwerp, verificatie en open opties",
    [
      "Preview-renderer (mdToHtml)",
      "Referenties: gegroepeerd en met plafond",
      "Meertaligheid (interface, beschrijvingen en brief)",
      "Geverifieerd",
      "Mogelijke uitbreidingen",
    ],
  ],
];

// Deze twee blijven in README.md staan.
const BLIJFT = ["Gebruik", "Bestanden"];

function leesSecties(bron) {
  const regels = bron.split("\n");
  const kop = [];
  const secties = new Map();
  let huidig = null;
  for (const regel of regels) {
    if (regel.startsWith("## ")) {
      huidig = regel.slice(3).trim();
      secties.set(huidig, [regel]);
    } else if (huidig === null) {
      kop.push(regel);
    } else {
      secties.get(huidig).push(regel);
    }
  }
  return { kop, secties };
}

function main() {
  if (!fs.existsSync(README)) {
    console.error(`split-readme: ${README} bestaat niet`);
    process.exit(1);
  }
  const { kop, secties } = leesSecties(fs.readFileSync(README, "utf8"));

  // Vooraf controleren: alles wat verhuist of blijft moet bestaan. Anders
  // schrijven we niets, want een halve split is erger dan geen split.
  const verwacht = [...GROEPEN.flatMap(([, , koppen]) => koppen), ...BLIJFT];
  const ontbreekt = verwacht.filter((t) => !secties.has(t));
  if (ontbreekt.length) {
    console.error("split-readme: deze secties staan niet in README.md:");
    for (const t of ontbreekt) console.error(`  - ${t}`);
    console.error("Niets gewijzigd.");
    process.exit(1);
  }

  fs.mkdirSync(path.join(WORTEL, "docs"), { recursive: true });

  for (const [bestand, titel, koppen] of GROEPEN) {
    const delen = [`# ${titel}`, "", "Terug naar de [README](../README.md).", ""];
    for (const k of koppen) {
      delen.push(...secties.get(k));
      // secties bevatten de kopregel zelf; zorg voor één lege regel ertussen
      while (delen.length && delen[delen.length - 1] === "") delen.pop();
      delen.push("", "");
    }
    const tekst = delen.join("\n").replace(/\n{3,}/g, "\n\n").trimEnd() + "\n";
    fs.writeFileSync(path.join(WORTEL, bestand), tekst, "utf8");
    console.log(`geschreven: ${bestand} (${koppen.length} secties)`);
  }

  const index = [
    "## Documentatie",
    "",
    "De rest van de uitleg staat in `docs/`, één bestand per onderwerp.",
    "",
    "| Document | Inhoud |",
    "|----------|--------|",
    ...GROEPEN.map(
      ([bestand, titel, koppen]) =>
        `| [${bestand}](${bestand}) | ${titel}: ${koppen.join(", ")} |`,
    ),
    "| [docs/testdekking.md](docs/testdekking.md) | Dekking per testsectie |",
    "",
  ];

  const nieuw = [
    ...kop,
    ...secties.get("Gebruik"),
    ...index,
    ...secties.get("Bestanden"),
  ]
    .join("\n")
    .replace(/\n{3,}/g, "\n\n")
    .trimEnd() + "\n";

  fs.writeFileSync(README, nieuw, "utf8");
  console.log(`herschreven: README.md (${nieuw.length} tekens)`);
}

main();
