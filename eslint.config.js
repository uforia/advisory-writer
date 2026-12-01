/* ESLint-configuratie (flat config, ESLint 10).
   `npm run lint` draait naast `node --check` ook deze config: die vangt wat
   een syntaxcheck per definitie niet ziet — een ongebruikte variabele, een
   vergeten `await` in een async functie, een globale die niet bestaat.

   Bewust géén `recommended`-set: die brengt regels mee die hier ruis
   opleveren (stijlregels die de bestaande opmaak tegenspreken) en de
   onderhoudslast is dan hoger dan de winst. Wat hier staat is de set die
   daadwerkelijk fouten ving of kan vangen in deze codebase.

   De omgevingen staan per bestandsgroep: app.js draait in de browser,
   test/ en eslint.config.js in Node. Zonder die splitsing klaagt no- undef
   over `window` in de app en over `require` in de tests. */
"use strict";

const browserGlobals = {
  window: "readonly", document: "readonly", navigator: "readonly",
  location: "readonly", localStorage: "readonly", sessionStorage: "readonly",
  fetch: "readonly", console: "readonly", setTimeout: "readonly",
  clearTimeout: "readonly", setInterval: "readonly", clearInterval: "readonly",
  Blob: "readonly", URL: "readonly", URLSearchParams: "readonly",
  Intl: "readonly", AbortController: "readonly", AbortSignal: "readonly",
  confirm: "readonly", globalThis: "readonly", Promise: "readonly",
};

const nodeGlobals = {
  require: "readonly", module: "readonly", exports: "readonly",
  process: "readonly", console: "readonly", __dirname: "readonly",
  setTimeout: "readonly", clearTimeout: "readonly",
  setInterval: "readonly", clearInterval: "readonly",
  URLSearchParams: "readonly", Buffer: "readonly",
};

const kernRegels = {
  // De regel die de syntaxcheck mist: een variabele die niemand leest is
  // bijna altijd een overblijfsel van een herschrijving. `args: "after-used"`
  // laat ongebruikte functieparameters met rust (die zijn vaak een
  // bewuste API-vorm, zoals de tweede parameter van een callback).
  "no-unused-vars": ["error", { args: "after-used", caughtErrors: "none" }],
  // Een globale die niet bestaat is een ReferenceError in de browser.
  "no-undef": "error",
  // Een async functie zonder await is meestal een vergeten await elders of
  // een functie die niet async had moeten zijn.
  "require-await": "error",
  // new Promise(async ...) is een ant-pattern: de rejection ontsnapt.
  "no-async-promise-executor": "error",
  // Vergelijking met == die geen null-check is, is bijna altijd een typefout.
  eqeqeq: ["error", "smart"],
  // Een gedeclareerde variabele twee keer in hetzelfde bereik.
  "no-redeclare": "error",
  // Ongrijpbare fouten: een catch die niets doet mag (dat is hier een
  // bewuste keuze bij localStorage-quota), maar een lege block niet.
  "no-empty": ["error", { allowEmptyCatch: true }],
  "no-constant-condition": ["error", { checkLoops: false }],
  "no-dupe-keys": "error",
  "no-dupe-args": "error",
  "no-fallthrough": "error",
  "no-unreachable": "error",
  "use-isnan": "error",
  "valid-typeof": "error",
};

// Testdubbels zijn bewust async zonder await: ze vervangen een API die een
// Promise teruggeeft (namaak-fetch, namaak-html2canvas). require-await zou
// elke dubbel aanwijzen en de suite dwingen om er een kunstmatige await in te
// zetten, wat de dubbel minder trouw maakt aan het echte contract. De regel
// blijft staan waar hij telt: in app.js. no-unused-vars blijft hier wél aan,
// want die vond twee echte overblijfselen.
const testRegels = { ...kernRegels, "require-await": "off" };

module.exports = [
  {
    // De CDN-bestanden en de PDF-uitvoer zijn geen bron van ons.
    ignores: ["node_modules/**", "docs/**"],
  },
  {
    files: ["app.js"],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: "script",
      globals: browserGlobals,
    },
    rules: kernRegels,
  },
  {
    files: ["test/**/*.js", "tools/**/*.js", "eslint.config.js"],
    languageOptions: {
      ecmaVersion: 2023,
      sourceType: "commonjs",
      globals: nodeGlobals,
    },
    rules: testRegels,
  },
];
