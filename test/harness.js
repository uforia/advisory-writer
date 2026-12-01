/* Testharness voor de UI-suite: de gedeelde infrastructuur achter de vier
   testbestanden (29.11.2026).

   Dit bestand bevat de gedeelde infrastructuur die vóór de splitsing boven
   in test-ui.js stond, woordelijk hetzelfde: de DOM-stub (stub-elements per
   selector gecachet, zodat de app en de tests dezelfde objecten delen), de
   sandbox met de tijd-schaal, het laden van app.js in een vm-context met de
   __api-haken, de check/cases-verzamelaar en de TAP-registratie.

   Bestandsverdeling (de sectienummers lopen door over de vier bestanden;
   de dekking per bestand staat in diens eigen kop):
   - test-ui.js          secties  1-20   kern: pure functies, buildMarkdown,
                                         fetchJson/generate, KEV/EPSS,
                                         geschiedenis, a11y, mdToHtml,
                                         print-PDF-CSS, EPSS, distributeurs
   - test-ui-export.js   secties 21-25c, PDF-export: jsPDF-loop, kop-helper,
                         35, 46           geschiedenislabel, stroomschema,
                                         html2canvas-raster, canvaslimiet,
                                         weeskop- en blokknip op de repengrens
   - test-ui-net.js      secties 26-27,  afbreekbare verzoeken, printdialoog,
                         29-34, 36-39,    timeouts, NVD-bundeling, klembord,
                         51-53            cooldown, compactie, parallelfase,
                                          stroomweigering, deellink, retry,
                                          sneltoets, README-splitsing, docx
   - test-ui-taal.js     secties 40-45   distributeurs uitgebreid, paged.js,
                                         beschrijvingstaal, interfacetaal,
                                         EXTRA_TRACKERS-groei, tweetalige brief
   - test-cvss.js        apart: de CVSS-scorer (ongewijzigd)

   Elk bestand opent via deze harness een verse app-instantie in een eigen
   vm-sandbox (eigen localStorage/sessionStorage), dus tussen bestanden
   staat alle staat schoon; binnen een bestand geldt de bestaande volgorde
   en stub-hygiëne onveranderd. De check-cases registreren als TAP-subtests
   onder één eigen ouder-test per bestand (registreerSuite). Er staat nergens
   meer een vast totaal: de runner rapporteert de som, en elke suite heeft
   een eigen sanity-ondergrens die een kapotte import of een vroegtijdige
   gooi vangt.

   Run: npm test   (vanuit de projectmap). Gebruik niet `node --test test/`:
   Node 24 vat een kale mapnaam op als module-entry en faalt met MODULE_NOT_FOUND;
   het npm-script noemt de vijf testbestanden daarom expliciet. */
"use strict";

const fs = require("fs");
const path = require("path");
const vm = require("vm");
// node:test: de suites verzamelen hun cases via check(); registreerSuite
// draait ze om naar TAP-subtests. De naam `test` wordt tapTest genoemd omdat
// in de suites overal regex-.test()-aanroepen staan (method calls, geen
// botsing, maar dit maakt het verschil expliciet).
const { test: tapTest } = require("node:test");

// ---- minimale browser-stub zodat app.js ladingsgewijs meedraait ----
const noop = () => {};
const stubEl = () => {
  const classLog = []; // bijhouden welke classList-operaties de app doet
  return {
  value: "", textContent: "", innerHTML: "", open: false, checked: false, style: {},
  classLog,
  classList: { add: (c) => classLog.push(["add", c]), remove: (c) => classLog.push(["remove", c]), contains: (c) => classLog.some(([op, x]) => op === "add" && x === c) },
  // setAttribute en addEventListener zijn geen noop meer: de a11y-test
  // controleert aria-pressed na een tabklik en heeft dus de gezette
  // attributen en de geregistreerde handlers nodig.
  // removeAttribute bestaat ook: de aria-busy-throttle van setStatus
  // zet het attribuut en haalt het na de debounce weer weg; de a11y-check
  // in sectie 34 leest beide stappen via attrs mee.
  attrs: {}, setAttribute(k, v) { this.attrs[k] = v; }, removeAttribute(k) { delete this.attrs[k]; },
  listeners: {}, addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
  querySelector: () => stubEl(),
  // querySelectorAll bestaat ook: de raster-route leest de kopposities
  // (h1-h4) en blokonderkanten uit de verborgen kopie; de namaak-html2canvas
  // van de tests zet er zelf een op het kopie-element om posities te simuleren.
  querySelectorAll: () => [],
  // appendChild/remove en de canvas-methoden zijn er voor de html2canvas-
  // route: de verborgen kopie van de preview wordt toegevoegd (children
  // houdt bij) en de repen zijn canvas-elementen (getContext/toDataURL).
  // remove noteert nu ook: de html2canvas-tests controleren of de verborgen
  // kopie bij een mislukte tekening daadwerkelijk wordt opgeruimd (finally).
  children: [], appendChild(c) { this.children.push(c); }, removed: false, remove() { this.removed = true; },
  // click is een noop: de download-, JSON- en Word-handlers maken een
  // tijdelijke <a> aan en klikken erop. Zonder deze methode struikelt een
  // test die zo'n handler echt aanroept op een TypeError.
  click: noop,
  getContext: () => ({ drawImage: noop }), toDataURL: () => "data:reep",
  }; };
// In-memory opslag-stubs: LocalStorage (veldgeheugen, staatsherstel,
// geschiedenis) en sessionStorage (KEV- en CVE-cache) zijn nu wél aanwezig,
// zodat cache- en geschiedenistests echte lees-/schrijfbewerkingen krijgen.
// (De try/catch-robuustheid van app.js wordt niet getest; in de browser kan
// opslag ontbreken of blokkeren, en dan draait de app alsnog gewoon.)
const mkStorage = () => {
  const m = new Map();
  return {
    getItem: (k) => (m.has(k) ? m.get(k) : null),
    setItem: (k, v) => { m.set(k, String(v)); },
    removeItem: (k) => { m.delete(k); },
    // clear bestaat in de echte browser ook; sectie 26 maakt de sessieopslag
    // expliciet leeg vóór de KEV-afbraaktesten (de echte localStorage- en
    // sessionStorage-API's kennen allebei clear()).
    clear: () => { m.clear(); },
  };
};
// Stub per selector cachen: app.js bewaart de elementreferenties bij het
// laden; tests moeten dáár waarden kunnen zetten (bijv. prioriteit-select).
const elCache = new Map();
// De stub krijgt een id afgeleid van de cache-sleutel (#advisory-title ->
// advisory-title), want de app gebruikt el.id: saveField schrijft het
// veldgeheugen op data[el.id], en zonder id belandde alles daar op de
// sleutel "undefined" (de veldgeheugencheck vond dan nooit "advisory-title").
const cachedStub = (key) => {
  if (!elCache.has(key)) { const el = stubEl(); el.id = key.replace(/^#/, ""); elCache.set(key, el); }
  return elCache.get(key);
};
// Openstaande app-timers (via de wrapper hieronder) worden bijgehouden
// zodat de ouder-test aan het eind van de suite wat nog in de event loop
// staat kan wegruimen; zie de toelichting bij de sandbox.
const sandboxOpenTimers = new Set();
// Virtuele klok: elke timer die de APP plant, verloopt in
// een tiende van de echte milliseconden - de plaatjescap van 3 s duurt zo
// 300 ms, de paged-watchdog van 4 s 400 ms en de printvertraging van
// 250 ms 25 ms. De app merkt er zelf niets van: hij kent alleen zijn eigen
// constanten, en de suite-wachttijden (secties 27, 34 en 41) staan op
// dezelfde schaal ingesteld. Dat scheurt de suite van ~29 s naar enkele
// seconden zonder één tijdpad ongetest te laten; de echte tijdsduur van
// de constanten staat in de bron en wordt daar bron-gecheckt. Zet de
// factor op 1 om alles in echte tijd te zien draaien.
const TIJD_SCHAAL = 0.1;
const sandbox = {
  document: {
    querySelector: (sel) => cachedStub(sel),
    getElementById: (id) => cachedStub("#" + id),
    // De app hangt de Ctrl/Cmd+Enter-sneltoets op document (V7). De stub
    // bewaart de handlers, zodat een test de toets kan nabootsen met een
    // namaak-event; zonder deze methode zou app.js bij het laden al
    // struikelen en faalde elk UI-testbestand.
    listeners: {},
    addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
    // createElement geeft een iframe een contentWindow: de printdialoog-
    // terugval van de html2canvas-tests schrijft naar en print op het
    // iframe-document (alles genotuleerd of noop, geen echte afdruk).
    createElement: (tag) => {
      const el = stubEl();
      if (tag === "iframe") {
        el.contentWindow = {
          // createElement/head bestaan omdat de printroute de paged.js-polyfill
          // nu zelf aan het printdocument aanhangt (geen inline script meer,
          // zie de CSP in index.html): het script-element wordt hier
          // aangemaakt en in head geplaatst.
          document: {
            open: noop, write: noop, close: noop, images: [],
            createElement: () => ({ style: {}, setAttribute: noop, addEventListener: noop }),
            head: { appendChild: noop },
          },
          addEventListener: noop, removeEventListener: noop, focus: noop, print: noop,
        };
      }
      return el;
    },
    body: cachedStub("#body"),
    // stubben voor vertaalUi(): de document-stub vertaalt niets (lege
    // lijst) en de html-taal staat in documentElement (sectie 43)
    querySelectorAll: () => [],
    documentElement: { lang: "nl" },
  },
  localStorage: mkStorage(),
  sessionStorage: mkStorage(),
  location: { search: "", origin: "http://localhost:8080", pathname: "/" },
  URLSearchParams,
  // Object-URL's voor de downloadhandlers (.md, .json, .docx): de stub geeft
  // een vaste naam terug en doet niets bij het vrijkomen. Alleen de
  // handlers gebruiken dit; de rest van de app raakt URL niet aan.
  URL: { createObjectURL: () => "blob:nep", revokeObjectURL: noop },
  navigator: {},
  fetch: async () => { throw new Error("geen netwerk in test"); },
  confirm: () => false,
  Blob: class {},
  console,
  // Geteelde setTimeout/clearTimeout: de app plant timers die de suite
  // overleven - de printdialoog heeft bijvoorbeeld een opruimtimer van
  // 120 s. Die houden de event loop twee minuten live ná de laatste
  // check; de Node-testrunner merkt zo'n nazwemmer aan met "Promise
  // resolution is still pending but the event loop has already resolved".
  // De wrappers houden openstaande ids bij; de ouder-test ruimt ze na de
  // laatste check op, zodat het proces meteen kan afsluiten. Suite-eigen
  // wachttijden (secties 27, 34 en 41) gebruiken de echte setTimeout van
  // deze module en staan hier buiten schot; zij zijn zelf verlaagd naar
  // dezelfde TIJD_SCHAAL-schaal als de app-timers hieronder.
  setTimeout: (fn, ms, ...args) => {
    const id = setTimeout(() => { sandboxOpenTimers.delete(id); fn(...args); },
      Math.round(ms * TIJD_SCHAAL));
    sandboxOpenTimers.add(id);
    return id;
  },
  clearTimeout: (id) => { if (id) sandboxOpenTimers.delete(id); clearTimeout(id); },
};
const src = fs.readFileSync(path.join(__dirname, "..", "app.js"), "utf8");
const htmlSrc = fs.readFileSync(path.join(__dirname, "..", "index.html"), "utf8");
const cssSrc = fs.readFileSync(path.join(__dirname, "..", "style.css"), "utf8");
const context = vm.createContext(sandbox);
// De app stelt zijn interne API alleen beschikbaar wanneer deze vlag vóór
// het laden in de context staat. De namenlijst staat
// daardoor in app.js zelf, naast de functies die hij noemt: wordt daar een
// functie hernoemd, dan faalt die lijst — de plek waar de naam thuishoort —
// in plaats van een ReferenceError diep in deze harness. De vlag bestaat
// alleen in de testcontext; in de browser is globalThis.__ADVISORY_WRITER_TEST__
// undefined en doet de app niets extra.
sandbox.__ADVISORY_WRITER_TEST__ = true;
vm.runInContext(src, context);
const api = sandbox.__api;
if (!api) throw new Error("app.js leverde geen __api op: staat de testvlag nog vóór het laden?");

// Alle setStatus-schrijfsignalen bijhouden: de statushost is een stub,
// dus de textContent wordt als getter/setter opnieuw gedefinieerd. (Na de
// splitsing in de harness: sectie 14 introduceerde dit oorspronkelijk,
// maar secties 23, 25, 31, 34, 37 en 38 lezen en wissen dezelfde lijst —
// nu over de vier bestanden heen, elk binnen hun eigen sandbox.)
const statusWrites = [];
Object.defineProperty(cachedStub("#status"), "textContent", {
  get: () => (statusWrites.length ? statusWrites[statusWrites.length - 1] : ""),
  set: (v) => { statusWrites.push(v); },
  configurable: true,
});

// CVE-fixture met patchversie, buildMarkdown-uitvoeringen en de distributeur-
// en taalchecks (was sectie 6b; na de splitsing gedeeld door de kern-,
// export- en taalsuite).
const cvePatch = (id, product, lessThan) => ({
  id,
  descriptions: [{ lang: "en", value: `beschrijving van ${id}` }],
  metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } }] },
  affected: [{ affectedData: [{ vendor: "v", product, versions: lessThan ? [{ status: "affected", lessThan }] : [] }] }],
  references: [{ url: `https://example.com/${id}` }],
});

// Cases worden verzameld en pas ná afloop van de suite (in registreerSuite)
// als subtests geregistreerd; de vergelijking blijft JSON-gelijkheid zoals
// de suite altijd deed, dus geen enkele verwachting verandert van betekenis.
// Let op: check() evalueert NU, op het moment van aanroepen. De
// registratie gebeurt ná afloop van de suite, en wie dan pas vergelijkt
// vergelijkt levende referenties: de classLog van de retry-knop-stub
// groeit bijvoorbeeld mee met elke latere generatiebeurt, en dan ziet
// een check die na beurt 1 twee entries noteerde straks acht entries uit
// vier beurten. Daarom hier vergelijken en het oordeel opslaan.
const cases = [];
function check(name, actual, expected) {
  const a = JSON.stringify(actual);
  const e = JSON.stringify(expected);
  cases.push({ name, ok: a === e, msg: `verwacht ${e}, gekregen ${a}` });
}

/* Één ouder-test per bestand, daarin één TAP-subtest per case. De asynchrone
   secties lopen nog als het bestand synchroon is uitgelopen; registratie
   vóórdat die cases bestaan kan niet, en node:test negeert testaanroepen
   die ná afloop van de root-test binnenkomen. Daarom één ouder-test die
   synchroon wordt aangemaakt, daarin de suite-promise (kantEnKlaar) wordt
   afgewacht en daarna pas de subtests worden aangemaakt: het proces blijft
   live en elke case krijgt zijn eigen TAP-regel. Een gooiende sectie laat
   de suite-promise afwijzen: de ouder-test faalt dan met die fout, in
   plaats van dat process.exit stilzwijgend vertrok.
   Bestendig afsluiten: zolang de ouder-test loopt, mag de event loop niet
   leeglopen; het interval wordt gewist zodra de ouder-test is afgerond
   (ook bij een afwijzende suite-promise). De ondergrens-borg in plaats van
   een vast aantal: een suite mag vrij groeien — een nieuwe case voldoet
   altijd aan de grens — maar als er cases verdwijnen (een sectie die door
   een gooiende uitzondering is overgeslagen, een check die voorwaardelijk
   niet draaide) faalt de ouder-test hierop. */
function registreerSuite(naam, ondergrens, kantEnKlaar) {
  const levendHouden = setInterval(() => {}, 1000);
  tapTest(naam, async (t) => {
    try {
      await kantEnKlaar;
      // Nazwemmers van de app weg halen vóór de registratie: timers die de
      // app tijdens de suite plantte en nooit meer nodig heeft (de 120-s-
      // opruimtimer van de printdialoog, een losse aria-busy-debounce) mogen
      // het afsluiten niet meer kunnen rekken of verstoren.
      for (const id of sandboxOpenTimers) clearTimeout(id);
      sandboxOpenTimers.clear();
      for (const c of cases) {
        await t.test(c.name, () => {
          if (!c.ok) throw new Error(c.msg);
        });
      }
      if (cases.length < ondergrens) {
        throw new Error(`slechts ${cases.length} cases uitgevoerd (ondergrens ${ondergrens} voor ${naam})`);
      }
    } finally {
      clearInterval(levendHouden);
    }
  });
}

module.exports = {
  fs,
  path,
  vm,
  tapTest,
  noop,
  stubEl,
  mkStorage,
  cachedStub,
  sandbox,
  sandboxOpenTimers,
  TIJD_SCHAAL,
  src,
  htmlSrc,
  cssSrc,
  api,
  statusWrites,
  cvePatch,
  cases,
  check,
  registreerSuite,
};
