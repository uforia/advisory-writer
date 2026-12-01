/* ============================================================
   Advisory Writer — bouwt security advisories uit CVE-nummers.
   Eén pagina, geen build: open index.html in de browser.

   Oriëntatie (de volledige uitleg staat in README.md en docs/):
     - Vier databronnen, alle CORS-enabled en zonder verplichte
       sleutel: NVD API 2.0, CVE Program (terugval), CISA KEV en
       FIRST EPSS.
     - Brief in CERT-stijl: Versie → aanhef → aankondiging → Impact →
       Handelingsperspectieven & Adviezen → Technische Details →
       afsluiting → geadresseerden → Disclaimer.
     - Vier PDF-routes achter drie knoppen: jsPDF (kale tekst),
       html2canvas-pro (raster van de preview), en de printdialoog kaal
       of met paged.js. Elke route valt terug op de printdialoog als zijn
       CDN-bibliotheek ontbreekt of faalt.
     - Daarnaast een Word-export (.docx) die het pakket zelf samenstelt:
       een store-only ZIP met de acht XML-delen, dus zonder extra CDN en
       met selecteerbare tekst.
     - Drie taalkeuzes: CVE-beschrijvingen, interface en brief.

   Opbouw van dit bestand: DOM-referenties, woordenboeken (UI_TEKSTEN,
   BRIEF_TEKSTEN), pure helpers (parsing, opmaak, bouwers), de
   netwerklaag (fetch met retry/backoff en cache), de UI-laag (kaarten,
   statusbalk, geschiedenis), export (PDF, print, deellink) en tot slot
   de testhaak. Zoek op de scheidingsregels "// ----------" om een
   sectie te vinden.
   ============================================================ */

"use strict";

// ---------- DOM ----------
const $ = (sel) => document.querySelector(sel);
const cveInput = $("#cve-input");
const titleInput = $("#advisory-title");
const refInput = $("#advisory-ref");
const dateInput = $("#pub-date");
const prioriteitSelect = $("#prioriteit-select");
// Taalkeuze voor de CVE-beschrijvingen; zie taalVoorkeur().
const taalSelect = $("#taal-select");
// Taalkeuze van de interface; zie uiTaal()/vertaalUi().
const uiTaalSelect = $("#ui-taal");
// Taalkeuze van de brief; zie briefTaal()/B().
const briefTaalSelect = $("#brief-taal");
const aankondigerInput = $("#aankondiger");
const aankondigingDatumInput = $("#aankondiging-datum");
const bijnaamInput = $("#bijnaam");
const meldpuntInput = $("#meldpunt");
const aanhefInput = $("#aanhef");
const geadresseerdenInput = $("#geadresseerden");
const openingInput = $("#opening");
const impactInput = $("#impact");
const handelInput = $("#handelingsperspectieven");
const stroomInput = $("#stroomschema");
const versieInput = $("#advisory-versie");
const apiKeyInput = $("#nvd-apikey");
const noCacheInput = $("#no-cache");
const fetchBtn = $("#fetch-btn");
const copyBtn = $("#copy-btn");
const downloadBtn = $("#download-btn");
const jsonBtn = $("#json-btn");
const pdfBtn = $("#pdf-btn");
const pdfOpmaakBtn = $("#pdf-opmaak");
const docxBtn = $("#docx-btn");
const pdfPrintInput = $("#pdf-print");
const disclaimerStatusEl = $("#disclaimer-status");
const statusEl = $("#status");
const dataPanel = $("#data-panel");
const cveCards = $("#cve-cards");
const outputPanel = $("#output-panel");
const previewEl = $("#advisory-preview");
const rawEl = $("#advisory-raw");
const regenBtn = $("#regen-btn");
const historySelect = $("#history-select");
const histLabelInput = $("#hist-label");
const histDelBtn = $("#hist-del");
const histClearBtn = $("#hist-clear");
const diffBtn = $("#diff-btn");
const diffPanel = $("#diff-panel");
const controleBtn = $("#controle-btn");
const controlePanel = $("#controle-panel");
const verversBtn = $("#ververs-btn");
// Retry-knop na uitval: staat in index.html verborgen en verschijnt
// alleen na een generatiebeurt met ten minste één zachte uitval.
const retryBtn = $("#retry-btn");

let advisories = [];   // fetched + normalised CVE data
let lastMarkdown = "";
let manualEdits = false; // raw-tekst handmatig gewijzigd: velden bouwen niet meer over
// AbortController van de KEV/EPSS-verzoeken die restoreState op de
// achtergrond start; een nieuwe generatie kapt ze af (zie generate()).
let achtergrondRun = null;

// ---------- Onthouden van ingevulde velden (LocalStorage) ----------
// Alle door de gebruiker ingevulde velden worden bij elke wijziging opgeslagen
// in LocalStorage en bij een volgend bezoek hersteld. Velden die de gebruiker
// nooit heeft aangeraakt, krijgen bij het openen hun automatische standaard
// (publicatiedatum = nu, voorbeeld-CVE). 'Velden wissen' wist het geheugen.

// ==================== MEERTALIGE UI ====================
// Twee talen, één woordenboek per taal. uiTaal() volgt hetzelfde patroon als
// taalVoorkeur(): vaste keuze boven auto, auto volgt de browsertaal; bij een
// onbekende of ontbrekende browsertaal blijft de interface in het Nederlands
// (de moedertaal van de app), want dan staat het veld op "auto" en is er
// verder niets te kiezen.
function uiTaal() {
  const v = (uiTaalSelect && uiTaalSelect.value) || "auto";
  if (v === "nl" || v === "en") return v;
  const nav = String((navigator && navigator.language) || "");
  if (!nav) return "nl"; // geen browsertaal bekend (oude browser, sandbox): moedertaal
  return nav.toLowerCase().replace("_", "-").startsWith("nl") ? "nl" : "en";
}

// T(sleutel, vervangers): tekst uit het woordenboek van de actieve
// interface-taal, met {placeholder}-vervanging. Ontbreekt een sleutel in de
// voorkeurstaal dan valt T terug op het Nederlands; ontbreekt hij ook daar,
// dan komt de sleutel zelf terug - een ontbrekende vertaling is dan zicht-
// baar in de interface in plaats van onzichtbaar.
function T(sleutel, vervangers) {
  const t = UI_TEKSTEN[uiTaal()] || UI_TEKSTEN.nl;
  let s = t[sleutel];
  if (s === undefined) s = UI_TEKSTEN.nl[sleutel];
  if (s === undefined) return sleutel;
  if (vervangers) {
    for (const k of Object.keys(vervangers)) s = s.split("{" + k + "}").join(String(vervangers[k]));
  }
  return s;
}

// Elke link die uit het woordenboek in de pagina belandt opent in een nieuw
// tabblad; zonder rel="noopener" krijgt die pagina een window.opener naar de
// app. Moderne browsers zetten dat impliciet (Chrome 88, Firefox 79, Safari
// 12.1), maar het is één regel om er niet van af te hangen - en de
// woordenboektekst hoeft dan niet op elke link afzonderlijk die attributen te
// herhalen. mdToHtml zet dezelfde rel al op zijn eigen links.
function beveiligLinks(el) {
  if (!el || !el.querySelectorAll) return;
  for (const a of el.querySelectorAll('a[target="_blank"]')) {
    if (a.setAttribute) a.setAttribute("rel", "noopener noreferrer");
  }
}

// Statieveel vertalen: elk element met data-i18n (tekst), data-i18n-html
// (tekst met markup, zoals de footer en de labels met hint-span),
// data-i18n-title, data-i18n-ph (placeholder) of data-i18n-aria (aria-label)
// krijgt de woordenboekversie van de actieve taal; <html lang> en de
// documenttitel volgen mee. Nieuw statieveel: geef het element het
// data-attribuut met een sleutel en voeg die sleutel in BEIDE talen aan
// UI_TEKSTEN toe; test 43(e) telt de attributen en faalt bij een eenzijdige
// toevoeging.
function vertaalUi() {
  const taal = uiTaal();
  if (typeof document === "undefined" || !document) return;
  if (document.documentElement) document.documentElement.lang = taal;
  document.title = T("paginatitel");
  const els = document.querySelectorAll
    ? document.querySelectorAll("[data-i18n],[data-i18n-html],[data-i18n-title],[data-i18n-ph],[data-i18n-aria]")
    : [];
  for (const el of els) {
    if (!el.getAttribute) continue;
    const kh = el.getAttribute("data-i18n-html");
    const k = kh != null ? kh : el.getAttribute("data-i18n");
    if (k != null) {
      if (kh != null) { el.innerHTML = T(k); beveiligLinks(el); }
      else el.textContent = T(k);
    }
    const kt = el.getAttribute("data-i18n-title");
    if (kt != null) el.setAttribute("title", T(kt));
    const kp = el.getAttribute("data-i18n-ph");
    if (kp != null) el.setAttribute("placeholder", T(kp));
    const ka = el.getAttribute("data-i18n-aria");
    if (ka != null) el.setAttribute("aria-label", T(ka));
  }
}

// Sleutels in deze dictionary zijn contract: index.html verwijst met
// data-i18n-sleutels naar de NL/EN-paren hieronder, en de runtime-strings
// van de statusbalk, de kaarten en de geschiedenis (T()-aanroepen in
// app.js) delen dezelfde lijst. De prioriteits- en taallopen van de
// selectlists worden wél meevertaald, maar de OPTIEWAARDEN ("Laag", ...) niet
// - die staan zo in de brief en in de CVSS-techniek van de kaarten.
const UI_TEKSTEN = {
  nl: {
    "paginatitel": "Advisory Writer — Security Advisories",
    "header.sub": "Genereer security advisories — vul alleen de CVE's in; de tekstvelden zijn optioneel.",
    "kop.invoer": "Invoer",
    "label.cve": "CVE's <span class=\"hint\">(een per regel of gescheiden door komma's)</span>",
    "label.titel": "Advisorytitel <span class=\"hint\">(optioneel, wordt automatisch gegenereerd)</span>",
    "ph.titel": "Kritieke kwetsbaarheden in nginx",
    "label.ref": "Advisorynummer <span class=\"hint\">(optioneel)</span>",
    "label.datum": "Publicatiedatum/tijd",
    "label.prioriteit": "Prioriteit <span class=\"hint\">(handmatig; auto = zwaarste CVSS over alle CVE's)</span>",
    "opt.pri.auto": "Automatisch (op basis van CVSS)",
    "opt.pri.laag": "Laag", "opt.pri.middel": "Middel", "opt.pri.hoog": "Hoog", "opt.pri.kritiek": "Kritiek",
    "label.taal": "Beschrijvingstaal <span class=\"hint\">(taal van de opgehaalde CVE-beschrijvingen; de brief volgt eigen keuze bij \u201eTaal brief\u201d)</span>",
    "taal.title": "Welk beschrijvingsexemplaar van de CVE's op de kaarten en in Technische Details komt; bij ontbreken van de voorkeurstaal valt dit terug op Engels en dan op de eerste beschrijving",
    "opt.taal.auto": "Automatisch (browsertaal)",
    "opt.taal.nl": "Nederlands (waar beschikbaar)",
    "opt.taal.en": "Engels",
    "label.uitaal": "Interfacetaal <span class=\"hint\">(taal van de app; de brief volgt eigen keuze bij \u201eTaal brief\u201d)</span>",
    "uitaal.title": "Taal van bediening, statusmeldingen en CVE-kaarten; de advisory en de CVE-beschrijvingen volgen eigen keuzes",
    "opt.uitaal.auto": "Automatisch (browsertaal)",
    "opt.uitaal.nl": "Nederlands",
    "opt.uitaal.en": "English",
    "label.brieftaal": "Taal brief <span class=\"hint\">(taal van de gegenereerde advisory; bediening en CVE-beschrijvingen volgen eigen keuzes)</span>",
    "brieftaal.title": "Taal van de gegenereerde advisory: titel, koppen, standaardimpact, standaardadviezen en afsluiting; eigen ingevulde veldteksten en een externe disclaimer.md worden niet vertaald",
    "opt.brieftaal.nl": "Nederlands",
    "opt.brieftaal.en": "English",
    "label.versie": "Advisoryversie <span class=\"hint\">(standaard 1.0; verhoog bij een herissue, bijv. 1.1)</span>",
    "label.apikey": "NVD API-sleutel <span class=\"hint\">(optioneel; verhoogt de NVD-limiet van 5 naar 50 req/30 s)</span>",
    "ph.apikey": "gratis aan te vragen op nvd.nist.gov (verplicht bij vele CVE's tegelijk)",
    "summary.textvelden": "Tekstvelden voor de brief <span class=\"hint\">(aanhef, aankondiging, impact, adviezen, geadresseerden)</span>",
    "label.aanhef": "Aanhef <span class=\"hint\">(optioneel, bijv. \"Beste NS-collega,\")</span>",
    "ph.aanhef": "Beste NS-collega,",
    "label.meldpunt": "Meldpunt <span class=\"hint\">(voor de centralisatie-alinea)</span>",
    "ph.meldpunt": "CERT via cert@cert.nl",
    "label.opening": "Opening <span class=\"hint\">(optionele alinea vóór de titel, bijv. \"Graag jullie zorgvuldige aandacht voor het onderstaande bericht.\")</span>",
    "ph.opening": "Graag jullie zorgvuldige aandacht voor het urgente onderstaande bericht.",
    "label.ankondiger": "Aangekondigd door <span class=\"hint\">(optioneel; anders vendor uit NVD)</span>",
    "ph.ankondiger": "Xint en F5/nginx",
    "label.ankonddatum": "Aankondigingsdatum <span class=\"hint\">(optioneel; anders publicatiedatum)</span>",
    "ph.ankonddatum": "18 november 2026",
    "label.bijnaam": "Bijnaam <span class=\"hint\">(optioneel, bijv. nginx2root)</span>",
    "ph.bijnaam": "sshhole",
    "label.impact": "Impact <span class=\"hint\">(vrije tekst; anders automatisch gegenereerde standaardimpact)</span>",
    "ph.impact": "Een succesvolle aanval kan leiden tot ...",
    "label.handel": "Eigen handelingsperspectieven <span class=\"hint\">één per regel; worden vóór de standaardadviezen geplaatst (bijv. interne systemen, AKS, RSMAN)</span>",
    "ph.handel": "Amazon Kubernetes Service: patch deze meteen.\nRSMAN\nBodyCam APIs",
    "label.stroom": "Stroomschema <span class=\"hint\">(optioneel; afbeelding-URL die onder de Handelingsperspectieven & Adviezen komt te staan, bijv. een eigen beslisboom of procesplaatje)</span>",
    "label.gead": "Geadresseerden <span class=\"hint\">(optioneel; wordt \"Deze mail is gestuurd aan: ...\")</span>",
    "ph.gead": "IT leads, IT managers, BISO's, TISO's, CTI en CSO",
    "vink.vers": "Vers ophalen (geen cache)",
    "vink.vers.title": "Opgeslagen CVE-gegevens (1 uur per browsersessie) overslaan en alles opnieuw bij NVD ophalen",
    "knop.ophalen": "Ophalen & genereren",
    "knop.kopieer": "Markdown kopiëren",
    "knop.download": ".md downloaden",
    "knop.json": "JSON exporteren",
    "knop.json.title": "Download de opgehaalde CVE-gegevens als JSON (compacte vorm, dezelfde die de geschiedenis bewaart): handig om ze in een ticket of een script te hergebruiken",
    "knop.pdf": "PDF exporteren",
    "knop.pdf.title": "Download de advisory als PDF-bestand (jsPDF); vink „PDF via printdialoog” aan voor de browserprintdialoog met alle HTML-opmaak",
    "knop.pdfopmaak": "PDF met opmaak",
    "knop.pdfopmaak.title": "Download de advisory als PDF met alle HTML-opmaak (tabelkaders, badges en het stroomschema-beeld): html2canvas-pro fotografeert de preview als raster. Tekst is dan niet selecteerbaar; ontbreekt de CDN of faalt het tekenen, dan opent de printdialoog",
    "knop.docx": "Word exporteren",
    "knop.docx.title": "Download de advisory als Word-document (.docx): koppen, opsommingen en de CVSS-tabel als echte Word-elementen, dus selecteerbaar en bewerkbaar. Het stroomschema staat als bijschrift met URL, want een extern plaatje wordt niet ingesloten",
    "vink.print": "PDF via printdialoog",
    "vink.print.title": "Genereer de PDF via de browserprintdialoog in plaats van de ingebouwde jsPDF-download (bijv. om vooraf te kijken of de opmaak klopt)",
    "knop.deellink": "Deellink kopiëren",
    "knop.deellink.title": "Kopieer een link met de ingevulde CVE's (?cve=...); de ontvanger opent de app met directe generatie",
    "knop.wissen": "Velden wissen",
    "knop.wissen.title": "Wis alle ingevulde velden en herstel de standaardwaarden",
    "hint.geheugen": "Ingevulde velden worden automatisch onthouden in deze browser (LocalStorage) en bij een volgend bezoek hersteld; het laatste resultaat wordt na herladen teruggezet. Opgehaalde CVE-gegevens worden één uur per browsersessie gecachet (vink „Vers ophalen” aan om die te omzeilen). Met „Velden wissen” keer je terug naar de standaardwaarden.",
    "kop.cvegegevens": "CVE-gegevens <span class=\"hint\">(NVD API 2.0 — controleer en bewerk waar nodig; de beschrijving is bewerkbaar en de wijziging komt direct in de advisory)</span>",
    "kop.resultaat": "Resultaat",
    "tab.preview": "Rendered",
    "tab.markdown": "Markdown",
    "knop.regen": "Opnieuw genereren uit velden",
    "knop.regen.title": "Bouw de tekst opnieuw uit de ingevulde velden en verwerp handmatige bewerkingen",
    "label.gesch": "Geschiedenis:",
    "label.gesch.title": "De laatste 8 gegenereerde advisory's in deze browser; herstel bevat ook de briefvelden van dat moment",
    "opt.leeg": "(leeg)",
    "hist-label.ph": "eigen naam van deze regel",
    "hist-label.aria": "Eigen naam voor de geselecteerde geschiedenisregel",
    "hist-label.title": "Geef de geselecteerde geschiedenisregel een eigen naam (bijv. ‘Testomgeving maart’). Enter of klik ernaast bewaart; leeg laten maakt de regel weer naamloos.",
    "knop.histdel": "Wis item",
    "knop.histdel.title": "Verwijder het geselecteerde geschiedenisitem",
    "knop.histclear": "Wis alles",
    "knop.histclear.title": "Wis de volledige geschiedenislijst (het laatste resultaat voor staatsherstel blijft apart bewaard)",
    "knop.diff": "Vergelijk met vorige versie",
    "knop.diff.title": "Toon de verschillen tussen de advisory op het scherm en de geselecteerde geschiedenisregel (of de nieuwste regel die afwijkt)",
    "knop.controle": "Controleer",
    "knop.controle.title": "Loop de advisory na op versie, advisorynummer, CVE-dekking, KEV-claim, patchregel, EPSS-regel en het stroomschema voordat je hem verstuurt",
    "knop.ververs": "Ververs KEV/EPSS",
    "knop.ververs.title": "Haal de misbruikstatus (CISA KEV) en de exploitkans (EPSS) opnieuw op zonder de CVE-gegevens opnieuw bij NVD te halen",
    "raw.aria": "Advisorytekst in Markdown, handmatig bewerkbaar",
    "raw.title": "Handmatig bewerkbaar; veldwijzigingen bouwen de tekst daarna niet meer over (knop 'Opnieuw genereren uit velden')",
    "footer": "Databronnen: <a href=\"https://nvd.nist.gov/developers/vulnerabilities\" target=\"_blank\">NVD API 2.0</a> · <a href=\"https://cveproject.github.io/docs/api\" target=\"_blank\">CVE Program API</a> · <a href=\"https://www.cisa.gov/known-exploited-vulnerabilities-catalog\" target=\"_blank\">CISA KEV</a> (actief misbruik) · <a href=\"https://api.first.org/data/v1/epss\" target=\"_blank\">FIRST EPSS</a> (exploitkans). Raadpleeg voor productinformatie de distributeurtrackers (Debian, Ubuntu, Red Hat, SUSE, Fedora, Amazon Linux en Alpine; extra per-CVE-links zoals Rocky Linux, Arch Linux, de Amazon ALAS-console en Oracle Linux komen uit de NVD-referenties). PDF-export via <a href=\"https://github.com/parallax/jsPDF\" target=\"_blank\">jsPDF</a> en, voor de download met HTML-opmaak, <a href=\"https://github.com/yorickshan/html2canvas-pro\" target=\"_blank\">html2canvas-pro</a> (CDN's; de printdialoog blijft de terugval).",
    "knop.retry": "Probeer opnieuw",
    "knop.retry.title": "Haal alles opnieuw op: probeert uitgevallen bronnen en mislukte nummers opnieuw (geslaagde nummers komen uit de cache)",
    // ---- runtime: statusbalk, kaarten en geschiedenis ---------------------
    "reset.vraag": "Alle ingevulde velden wissen en terugkeren naar de standaardwaarden?",
    "disclaimer.geladen": "Disclaimer: geladen uit {bestand} ({aantal} tekens).",
    "disclaimer.standaard": "Disclaimer: ingebouwde standaardtekst. Plaats disclaimer.md in de projectmap voor eigen tekst (via http-server).",
    "status.afgewezen": "Afgewezen",
    "status.afgewezen.note": "Deze CVE is door de CNA afgewezen (rejected) — controleer of het juiste nummer is gebruikt.",
    "status.nogan": "Nog niet geanalyseerd",
    "status.nogan.note": "De NVD-analyse is nog niet gereed; de gegevens zijn (voorlopig) uitsluitend door de CNA aangeleverd.",
    "status.nvd-poging": "{id}: NVD niet bereikbaar/gevonden ({reden}) — CVE Program API proberen...",
    "stroom.geweigerd": "Stroomschema-URL geweigerd ({schema}) — alleen http(s), relatief of data:image toegestaan: {url}",
    "stroom.hersteld": "Stroomschema-URL weer geaccepteerd; het beeld staat weer in de advisory.",
    "status.opnieuw": "Advisory opnieuw gegenereerd uit de velden.",
    "hist.hersteld": "Advisory uit geschiedenis ({wie}{label}) hersteld, inclusief de veldwaarden van dat moment. Klik op „Ophalen & genereren” voor actuele gegevens.",
    "hist.leeg": "(leeg)",
    "hist.handmatig": "(handmatig)",
    "state.hersteld": "Laatste resultaat hersteld uit deze browser. Klik op „Ophalen & genereren” voor actuele data.",
    "kaart.geen-gegevens": "Geen gegevens",
    "kaart.mislukt": "Gegevens konden niet worden opgehaald (NVD en CVE Program API niet bereikbaar of onbekend nummer). Controleer het nummer en klik nogmaals op „Ophalen & genereren”.",
    "kaart.niet-beschikbaar": "Niet beschikbaar",
    "kaart.kev-onbekend": "KEV-status onbekend",
    "kaart.kev-actief": "KEV: actief misbruik",
    "kaart.sinds": "sinds",
    "kaart.poc": "Exploit (PoC) beschikbaar",
    "kaart.kev-geen": "KEV: geen actief misbruik",
    "kaart.desc-label": "Beschrijving van {id}, bewerkbaar",
    "kaart.desc-title": "Bewerkbaar: wijzigingen komen direct in de advisory",
    "kaart.publicatie": "Publicatie:",
    "kaart.producten": "Producten:",
    "kaart.geen-producten": "(geen productdata — controleer distributeur)",
    "kaart.cveprog": "NVD niet bereikbaar/gegevens onvolledig: data afkomstig van de CVE Program API (door de CNA aangeleverd).",
    "gen.ongeldig": "Voer minstens één geldig CVE-nummer in (formaat CVE-2026-123158).",
    "gen.niet-herkend": " Niet als CVE herkend: {lijst}.",
    "gen.onverwacht": "Genereren mislukt door een onverwachte fout: {reden}.",
    "gen.start.1": "Ophalen van {aantal} CVE ({net} op te halen{cache})...",
    "gen.start.n": "Ophalen van {aantal} CVE's ({net} op te halen{cache})...",
    "gen.cache-uit": ", {n} uit cache",
    "gen.voortgang": "Ophalen {id} — {i}/{n} voltooid...",
    "gen.mislukt": "Ophalen mislukt voor: {lijst}. Controleer de nummers en/of netwerktogang.",
    "gen.klaar-deel": "Klaar. {ok} CVE(s) verwerkt{cache}, {mis} mislukt ({lijst}); advisory voor zover mogelijk gegenereerd.",
    "gen.klaar": "Klaar. {ok} CVE(s) verwerkt{cache} en advisory gegenereerd.",
    "gen.cache-deel": ", {n} uit cache (vink \"Vers ophalen\" aan voor actuele data)",
    "gen.epss-uit": " EPSS niet beschikbaar (api.first.org).",
    "kopieer.gelukt": "Markdown gekopieerd naar klembord.",
    "kopieer.mislukt": "Kopiëren mislukt: klembord niet beschikbaar (de app vereist https of localhost).",
    "share.gelukt": "Deellink gekopieerd: {url}",
    "share.url": "Deellink: {url}",
    "hist.verwijderd": "Geschiedenisitem verwijderd.",
    "hist.gewist": "Geschiedenis gewist.",
    "hist.kies-eerst": "Kies eerst een geschiedenisregel: het labelveld geeft die regel een eigen naam.",
    "hist.niet-vinden": "Geschiedenisregel niet gevonden (intussen gewist?).",
    "hist.hernoemd": "Geschiedenisregel hernoemd naar “{naam}”.",
    "hist.naamloos": "Eigen naam verwijderd; de regel toont weer alleen het tijdstempel.",
    "pdf.jspdf-klaar": "PDF gedownload als PDF-bestand (jsPDF). Voor de printdialoog met alle opmaak: vink “PDF via printdialoog” aan.",
    "pdf.print-open-fout": "Printdialoog kon niet worden geopend; gebruik de browserprint (Ctrl/Cmd+P).",
    "pdf.print-geopend": "Printdialoog geopend — kies daar “Opslaan als PDF” / “Save as PDF”.",
    "pdf.h2c-ontbreekt": "html2canvas en/of jsPDF niet geladen (CDN traag of geblokkeerd); printdialoog als terugval.",
    "pdf.h2c-run": "PDF met opmaak samenstellen (preview fotograferen)...",
    "pdf.h2c-klaar": "PDF met opmaak gedownload (raster: tekst is niet selecteerbaar).",
    "pdf.h2c-plaatje-traag": "PDF met opmaak gedownload, maar een afbeelding kwam niet binnen 3 seconden binnen; die staat als lege plek in de PDF.",
    "pdf.print-plaatje-traag": "Afdruk gestart, maar een afbeelding kwam niet binnen 3 seconden binnen; die staat als lege vlek in de afdruk.",
    "pdf.h2c-fout": "html2canvas-export mislukt; printdialoog als terugval.",
    "pdf.h2c-tehoog": "De advisory is te lang voor één canvasfoto; de printdialoog is geopend en levert dezelfde opmaak met selecteerbare tekst.",
    "docx.klaar": "Word-document gedownload (.docx).",
    "docx.fout": "Word-export mislukt; gebruik de .md-download of een van de PDF-routes.",
    "diff.kop": "Verschil met {label}: {weg} regel(s) weg, {bij} regel(s) bij",
    "diff.gelijk": "Geen verschillen: de tekst op het scherm is gelijk aan deze geschiedenisregel.",
    "diff.klaar": "Verschil getoond: {weg} regel(s) weg, {bij} regel(s) bij.",
    "diff.geen": "Geen geschiedenisregel om mee te vergelijken (de lijst is leeg).",
    "controle.kop": "Controle: {fout} fout(en), {waars} waarschuwing(en)",
    "controle.fout": "Fout",
    "controle.waarschuwing": "Waarschuwing",
    "controle.ok": "Geen bevindingen: versie, nummer, CVE-dekking en misbruikclaim kloppen met de gegevens.",
    "controle.klaar": "Controle afgerond: geen fouten, {waars} waarschuwing(en).",
    "controle.klaar-fout": "Controle afgerond: {fout} fout(en), {waars} waarschuwing(en).",
    "controle.versie": "De versie in de brief ({brief}) wijkt af van het versieveld ({veld}).",
    "controle.ref": "Het advisorynummer {ref} staat niet in de brief.",
    "controle.cve-ontbreekt": "Opgehaald maar niet in de brief: {lijst}.",
    "controle.cve-extra": "In de brief maar niet opgehaald: {lijst}.",
    "controle.kev-actief": "De bron meldt actief misbruik voor {lijst}, maar de brief zegt dat niet.",
    "controle.kev-geen": "De brief mist de KEV-regel terwijl er wel misbruikstatus beschikbaar is.",
    "controle.patch": "Voor {lijst} is een patchversie bekend, maar de brief noemt geen patchregel.",
    "controle.epss": "De brief mist de EPSS-regel terwijl er een score beschikbaar is.",
    "controle.impact": "Het impactveld is leeg: de brief gebruikt de standaardimpact.",
    "controle.handel": "Er zijn geen eigen handelingsperspectieven ingevuld.",
    "controle.stroom": "Stroomschema: {melding}",
    "ververs.bezig": "KEV en EPSS verversen...",
    "ververs.klaar": "Misbruikstatus ververst voor {n} CVE(s); {veranderd} status(sen) gewijzigd.",
    "ververs.geen": "Er zijn nog geen CVE-gegevens om te verversen.",
  },
  en: {
    "paginatitel": "Advisory Writer — Security Advisories",
    "header.sub": "Generate security advisories — fill in only the CVE numbers; the text fields are optional.",
    "kop.invoer": "Input",
    "label.cve": "CVE numbers <span class=\"hint\">(one per line or comma-separated)</span>",
    "label.titel": "Advisory title <span class=\"hint\">(optional, generated automatically)</span>",
    "ph.titel": "Critical vulnerabilities in nginx",
    "label.ref": "Advisory number <span class=\"hint\">(optional)</span>",
    "label.datum": "Publication date/time",
    "label.prioriteit": "Priority <span class=\"hint\">(manual; auto = heaviest CVSS across all CVEs)</span>",
    "opt.pri.auto": "Automatic (based on CVSS)",
    "opt.pri.laag": "Low", "opt.pri.middel": "Medium", "opt.pri.hoog": "High", "opt.pri.kritiek": "Critical",
    "label.taal": "Description language <span class=\"hint\">(language of the fetched CVE descriptions; the letter follows its own choice under \u201cLetter language\u201d)</span>",
    "taal.title": "Which description copy of the CVEs appears on the cards and in Technical Details; if the preferred language is missing it falls back to English and then to the first description",
    "opt.taal.auto": "Automatic (browser language)",
    "opt.taal.nl": "Dutch (where available)",
    "opt.taal.en": "English",
    "label.uitaal": "Interface language <span class=\"hint\">(language of the app; the letter follows its own choice under \u201cLetter language\u201d)</span>",
    "uitaal.title": "Language of the controls, status messages and CVE cards; the advisory and the CVE descriptions follow their own choices",
    "opt.uitaal.auto": "Automatic (browser language)",
    "opt.uitaal.nl": "Nederlands",
    "opt.uitaal.en": "English",
    "label.brieftaal": "Letter language <span class=\"hint\">(language of the generated advisory; the controls and the CVE descriptions follow their own choices)</span>",
    "brieftaal.title": "Language of the generated advisory: title, headings, standard impact, standard advice and closing; your own filled-in field texts and an external disclaimer.md are not translated",
    "opt.brieftaal.nl": "Nederlands",
    "opt.brieftaal.en": "English",
    "label.versie": "Advisory version <span class=\"hint\">(default 1.0; raise on a reissue, e.g. 1.1)</span>",
    "label.apikey": "NVD API key <span class=\"hint\">(optional; raises the NVD limit from 5 to 50 req/30 s)</span>",
    "ph.apikey": "free to request at nvd.nist.gov (required for many CVEs at once)",
    "summary.textvelden": "Letter text fields <span class=\"hint\">(salutation, announcement, impact, advice, addressees)</span>",
    "label.aanhef": "Salutation <span class=\"hint\">(optional, e.g. \"Dear colleague,\")</span>",
    "ph.aanhef": "Dear colleague,",
    "label.meldpunt": "Reporting point <span class=\"hint\">(for the centralisation paragraph)</span>",
    "ph.meldpunt": "CERT via cert@cert.nl",
    "label.opening": "Opening <span class=\"hint\">(optional paragraph before the title, e.g. \"Please give the message below your careful attention.\")</span>",
    "ph.opening": "Please give the urgent message below your careful attention.",
    "label.ankondiger": "Announced by <span class=\"hint\">(optional; otherwise vendor from NVD)</span>",
    "ph.ankondiger": "Xint and F5/nginx",
    "label.ankonddatum": "Announcement date <span class=\"hint\">(optional; otherwise publication date)</span>",
    "ph.ankonddatum": "18 November 2026",
    "label.bijnaam": "Nickname <span class=\"hint\">(optional, e.g. nginx2root)</span>",
    "ph.bijnaam": "sshhole",
    "label.impact": "Impact <span class=\"hint\">(free text; otherwise an auto-generated standard impact)</span>",
    "ph.impact": "A successful attack may lead to ...",
    "label.handel": "Own courses of action <span class=\"hint\">one per line; placed before the standard advice (e.g. internal systems, AKS, RSMAN)</span>",
    "ph.handel": "Amazon Kubernetes Service: patch this immediately.\nRSMAN\nBodyCam APIs",
    "label.stroom": "Flowchart <span class=\"hint\">(optional; image URL shown below the courses of action & advice, e.g. your own decision tree or process image)</span>",
    "label.gead": "Addressees <span class=\"hint\">(optional; becomes \"This mail was sent to: ...\")</span>",
    "ph.gead": "IT leads, IT managers, BISOs, TISOs, CTI and CSO",
    "vink.vers": "Fresh fetch (no cache)",
    "vink.vers.title": "Skip the stored CVE data (1 hour per browser session) and fetch everything from NVD again",
    "knop.ophalen": "Fetch & generate",
    "knop.kopieer": "Copy Markdown",
    "knop.download": "Download .md",
    "knop.json": "Export JSON",
    "knop.json.title": "Download the fetched CVE data as JSON (compact form, the same one the history stores): useful for reusing it in a ticket or a script",
    "knop.pdf": "Export PDF",
    "knop.pdf.title": "Download the advisory as a PDF file (jsPDF); tick “PDF via print dialog” for the browser print dialog with all HTML formatting",
    "knop.pdfopmaak": "Formatted PDF",
    "knop.pdfopmaak.title": "Download the advisory as a PDF with all HTML formatting (table borders, badges and the flowchart image): html2canvas-pro photographs the preview as a raster. Text is then not selectable; if the CDN is missing or drawing fails, the print dialog opens",
    "knop.docx": "Export Word",
    "knop.docx.title": "Download the advisory as a Word document (.docx): headings, lists and the CVSS table as real Word elements, so selectable and editable. The flowchart appears as a caption with URL, because an external image is not embedded",
    "vink.print": "PDF via print dialog",
    "vink.print.title": "Generate the PDF via the browser print dialog instead of the built-in jsPDF download (e.g. to check the formatting first)",
    "knop.deellink": "Copy share link",
    "knop.deellink.title": "Copy a link with the filled-in CVEs (?cve=...); the recipient opens the app with immediate generation",
    "knop.wissen": "Clear fields",
    "knop.wissen.title": "Clear all filled-in fields and restore the defaults",
    "hint.geheugen": "Filled-in fields are remembered automatically in this browser (LocalStorage) and restored on the next visit; the last result is restored after reloading. Fetched CVE data is cached for one hour per browser session (tick “Fresh fetch” to bypass it). “Clear fields” returns you to the defaults.",
    "kop.cvegegevens": "CVE data <span class=\"hint\">(NVD API 2.0 — check and edit where needed; the description is editable and changes go straight into the advisory)</span>",
    "kop.resultaat": "Result",
    "tab.preview": "Rendered",
    "tab.markdown": "Markdown",
    "knop.regen": "Regenerate from fields",
    "knop.regen.title": "Rebuild the text from the filled-in fields and discard manual edits",
    "label.gesch": "History:",
    "label.gesch.title": "The last 8 generated advisories in this browser; restore also includes the letter fields of that moment",
    "opt.leeg": "(empty)",
    "hist-label.ph": "your own name for this entry",
    "hist-label.aria": "Own name for the selected history entry",
    "hist-label.title": "Give the selected history entry your own name (e.g. ‘Test environment March’). Enter or click away saves; leaving it empty makes the entry nameless again.",
    "knop.histdel": "Delete entry",
    "knop.histdel.title": "Delete the selected history entry",
    "knop.histclear": "Clear all",
    "knop.histclear.title": "Clear the entire history list (the last result for state restore is kept separately)",
    "knop.diff": "Compare with previous version",
    "knop.diff.title": "Show the differences between the advisory on screen and the selected history entry (or the newest entry that differs)",
    "knop.controle": "Check",
    "knop.controle.title": "Review the advisory for version, advisory number, CVE coverage, KEV claim, patch line, EPSS line and the flowchart before you send it",
    "knop.ververs": "Refresh KEV/EPSS",
    "knop.ververs.title": "Fetch the exploitation status (CISA KEV) and the exploit probability (EPSS) again without re-fetching the CVE data from NVD",
    "raw.aria": "Advisory text in Markdown, manually editable",
    "raw.title": "Manually editable; field changes no longer rebuild the text afterwards (button 'Regenerate from fields')",
    "footer": "Data sources: <a href=\"https://nvd.nist.gov/developers/vulnerabilities\" target=\"_blank\">NVD API 2.0</a> · <a href=\"https://cveproject.github.io/docs/api\" target=\"_blank\">CVE Program API</a> · <a href=\"https://www.cisa.gov/known-exploited-vulnerabilities-catalog\" target=\"_blank\">CISA KEV</a> (active exploitation) · <a href=\"https://api.first.org/data/v1/epss\" target=\"_blank\">FIRST EPSS</a> (exploit probability). For product information consult the distributor trackers (Debian, Ubuntu, Red Hat, SUSE, Fedora, Amazon Linux and Alpine; additional per-CVE links such as Rocky Linux, Arch Linux, the Amazon ALAS console and Oracle Linux come from the NVD references). PDF export via <a href=\"https://github.com/parallax/jsPDF\" target=\"_blank\">jsPDF</a> and, for the download with HTML formatting, <a href=\"https://github.com/yorickshan/html2canvas-pro\" target=\"_blank\">html2canvas-pro</a> (CDNs; the print dialog remains the fallback).",
    "knop.retry": "Try again",
    "knop.retry.title": "Fetch everything again: retries failed sources and failed numbers (successful numbers come from the cache)",
    // ---- runtime: statusbalk, kaarten en geschiedenis ---------------------
    "reset.vraag": "Clear all filled-in fields and return to the defaults?",
    "disclaimer.geladen": "Disclaimer: loaded from {bestand} ({aantal} characters).",
    "disclaimer.standaard": "Disclaimer: built-in standard text. Place disclaimer.md in the project folder for your own text (via http-server).",
    "status.afgewezen": "Rejected",
    "status.afgewezen.note": "This CVE was rejected by the CNA — check that the right number was used.",
    "status.nogan": "Not yet analysed",
    "status.nogan.note": "The NVD analysis is not ready yet; the data was (provisionally) supplied only by the CNA.",
    "status.nvd-poging": "{id}: NVD unreachable/not found ({reden}) — trying the CVE Program API...",
    "stroom.geweigerd": "Flowchart URL rejected ({schema}) — only http(s), relative or data:image allowed: {url}",
    "stroom.hersteld": "Flowchart URL accepted again; the image is back in the advisory.",
    "status.opnieuw": "Advisory regenerated from the fields.",
    "hist.hersteld": "Advisory restored from history ({wie}{label}), including the field values of that moment. Click “Fetch & generate” for current data.",
    "hist.leeg": "(empty)",
    "hist.handmatig": "(manual)",
    "state.hersteld": "Last result restored from this browser. Click “Fetch & generate” for current data.",
    "kaart.geen-gegevens": "No data",
    "kaart.mislukt": "Data could not be fetched (NVD and CVE Program API unreachable or unknown number). Check the number and click “Fetch & generate” again.",
    "kaart.niet-beschikbaar": "Not available",
    "kaart.kev-onbekend": "KEV status unknown",
    "kaart.kev-actief": "KEV: actively exploited",
    "kaart.sinds": "since",
    "kaart.poc": "Exploit (PoC) available",
    "kaart.kev-geen": "KEV: no active exploitation",
    "kaart.desc-label": "Description of {id}, editable",
    "kaart.desc-title": "Editable: changes go straight into the advisory",
    "kaart.publicatie": "Publication:",
    "kaart.producten": "Products:",
    "kaart.geen-producten": "(no product data — check distributor)",
    "kaart.cveprog": "NVD unreachable/data incomplete: data from the CVE Program API (supplied by the CNA).",
    "gen.ongeldig": "Enter at least one valid CVE number (format CVE-2026-123158).",
    "gen.niet-herkend": " Not recognised as CVE: {lijst}.",
    "gen.onverwacht": "Generation failed due to an unexpected error: {reden}.",
    "gen.start.1": "Fetching {aantal} CVE ({net} to fetch{cache})...",
    "gen.start.n": "Fetching {aantal} CVEs ({net} to fetch{cache})...",
    "gen.cache-uit": ", {n} from cache",
    "gen.voortgang": "Fetching {id} — {i}/{n} done...",
    "gen.mislukt": "Fetch failed for: {lijst}. Check the numbers and/or network access.",
    "gen.klaar-deel": "Done. {ok} CVE(s) processed{cache}, {mis} failed ({lijst}); advisory generated as far as possible.",
    "gen.klaar": "Done. {ok} CVE(s) processed{cache}, advisory generated.",
    "gen.cache-deel": ", {n} from cache (tick “Fresh fetch” for current data)",
    "gen.epss-uit": " EPSS unavailable (api.first.org).",
    "kopieer.gelukt": "Markdown copied to clipboard.",
    "kopieer.mislukt": "Copy failed: clipboard unavailable (the app requires https or localhost).",
    "share.gelukt": "Share link copied: {url}",
    "share.url": "Share link: {url}",
    "hist.verwijderd": "History entry deleted.",
    "hist.gewist": "History cleared.",
    "hist.kies-eerst": "Select a history entry first: the label field gives that entry a name.",
    "hist.niet-vinden": "History entry not found (deleted in the meantime?).",
    "hist.hernoemd": "History entry renamed to “{naam}”.",
    "hist.naamloos": "Own name removed; the entry shows only the timestamp again.",
    "pdf.jspdf-klaar": "PDF downloaded as a PDF file (jsPDF). For the print dialog with all formatting: tick “PDF via print dialog”.",
    "pdf.print-open-fout": "Print dialog could not be opened; use the browser print (Ctrl/Cmd+P).",
    "pdf.print-geopend": "Print dialog opened — choose “Save as PDF” there.",
    "pdf.h2c-ontbreekt": "html2canvas and/or jsPDF not loaded (CDN slow or blocked); print dialog as fallback.",
    "pdf.h2c-run": "Composing formatted PDF (photographing the preview)...",
    "pdf.h2c-klaar": "Formatted PDF downloaded (raster: text is not selectable).",
    "pdf.h2c-plaatje-traag": "Formatted PDF downloaded, but an image did not arrive within 3 seconds; it appears as a blank spot in the PDF.",
    "pdf.print-plaatje-traag": "Print started, but an image did not arrive within 3 seconds; it appears as a blank patch in the print.",
    "pdf.h2c-fout": "html2canvas export failed; print dialog as fallback.",
    "pdf.h2c-tehoog": "The advisory is too long for a single canvas capture; the print dialog has been opened and delivers the same formatting with selectable text.",
    "docx.klaar": "Word document downloaded (.docx).",
    "docx.fout": "Word export failed; use the .md download or one of the PDF routes.",
    "diff.kop": "Difference from {label}: {weg} line(s) removed, {bij} line(s) added",
    "diff.gelijk": "No differences: the text on screen equals this history entry.",
    "diff.klaar": "Difference shown: {weg} line(s) removed, {bij} line(s) added.",
    "diff.geen": "No history entry to compare with (the list is empty).",
    "controle.kop": "Check: {fout} error(s), {waars} warning(s)",
    "controle.fout": "Error",
    "controle.waarschuwing": "Warning",
    "controle.ok": "No findings: version, number, CVE coverage and exploitation claim match the data.",
    "controle.klaar": "Check finished: no errors, {waars} warning(s).",
    "controle.klaar-fout": "Check finished: {fout} error(s), {waars} warning(s).",
    "controle.versie": "The version in the letter ({brief}) differs from the version field ({veld}).",
    "controle.ref": "The advisory number {ref} does not appear in the letter.",
    "controle.cve-ontbreekt": "Fetched but not in the letter: {lijst}.",
    "controle.cve-extra": "In the letter but not fetched: {lijst}.",
    "controle.kev-actief": "The source reports active exploitation for {lijst}, but the letter does not say so.",
    "controle.kev-geen": "The letter lacks the KEV line while exploitation status is available.",
    "controle.patch": "A patch version is known for {lijst}, but the letter has no patch line.",
    "controle.epss": "The letter lacks the EPSS line while a score is available.",
    "controle.impact": "The impact field is empty: the letter uses the standard impact.",
    "controle.handel": "No custom courses of action were filled in.",
    "controle.stroom": "Flowchart: {melding}",
    "ververs.bezig": "Refreshing KEV and EPSS...",
    "ververs.klaar": "Exploitation status refreshed for {n} CVE(s); {veranderd} status(es) changed.",
    "ververs.geen": "There is no CVE data to refresh yet.",
  },
};

// ==================== TWEETALIGE BRIEF ====================
// De brief is een derde, onafhankelijke taalkeuze naast bediening en
// beschrijvingstaal: het veld "Taal brief" (#brief-taal) bepaalt in welke
// taal de advisory zelf is opgebouwd. De brief is product, niet bediening:
// de keuze staat daarom vast op Nederlands tenzij de gebruiker kiest, en
// volgt géén browsertaal (anders zou hetzelfde nummer bij twee collega's
// in twee talen uit de bus komen zonder dat iemand dat koos). B() volgt
// exact hetzelfde patroon als T(): eigen woordenboek (BRIEF_TEKSTEN) met
// {placeholder}-vervanging en terugval op Nederlands per sleutel.
// De template is woord-voor-woord uit de Nederlandse briefteksten
// gehaald: bij keuze "nl" is de output byte-voor-byte hetzelfde als voor
// deze optie bestond (de tests uit sectie 6, 20 en 24 bewaken dat).
// Niet vertaald (bewuste grens): eigen ingevulde veldteksten (aanhef,
// opening, impact, eigen handelingsperspectieven, geadresseerden), de
// CVE-beschrijvingen (die volgen Beschrijvingstaal), prioriteitswaarden
// uit het selectieveld en een extern disclaimer.md (één bestand, één
// taal; de ingebouwde standaardtekst heeft wél twee varianten).
function briefTaal() {
  const v = (briefTaalSelect && briefTaalSelect.value) || "nl";
  return v === "en" ? "en" : "nl"; // vaste keuze, standaard Nederlands (geen auto)
}

function B(sleutel, vervangers) {
  const t = BRIEF_TEKSTEN[briefTaal()] || BRIEF_TEKSTEN.nl;
  let s = t[sleutel];
  if (s === undefined) s = BRIEF_TEKSTEN.nl[sleutel];
  if (s === undefined) return sleutel; // ontbrekende vertaling is zichtbaar, niet onzichtbaar
  if (vervangers) {
    for (const k of Object.keys(vervangers)) s = s.split("{" + k + "}").join(String(vervangers[k]));
  }
  return s;
}

// Taalkundige stukjes van de brief-template. De Nederlandse waarden zijn
// exact de zinnen die voor deze optie in buildMarkdown en de helper-
// functies stonden; de Engelse waarden zijn de uitlevervariant ernaast.
// Taaleigen vulling (hebben/zit, ledigNl) bestaat alleen in de Nederlandse
// tak; de Engelse tekst gebruikt de stukken die hij nodig heeft.
const BRIEF_TEKSTEN = {
  nl: {
    "kop.versie": "Versie:", "kop.impact": "## Impact",
    "kop.adviezen": "## Handelingsperspectieven & Adviezen",
    "kop.tech": "## Technische Details", "kop.disclaimer": "## Disclaimer",
    "kwets.enkel": "kwetsbaarheid", "kwets.meer": "kwetsbaarheden",
    "titel.kritiek": "Kritieke {kwets} in {product}",
    "titel.belangrijk": "Belangrijke {kwets} in {product}",
    "lett.ankondiging": "Op {datum} {hebben} {partij} een aankondiging gedaan dat er {ledigNl}{ernstigNl} {kwets} {zit} in {product}.",
    "lett.bijnaam": " Deze {kwets} {wordt} \u201c{bijnaam}\u201d genoemd.",
    "adv.aanwezig": "Controleer of {product} in uw omgeving aanwezig is, ook op onverwachte plekken (Docker-images, minimale Linux-installaties, embedded systemen).",
    "adv.nietpatchen": "Indien u niet direct kunt (laten) patchen, beperk dan de bereikbaarheid van de betreffende dienst en patch zodra het kan.",
    "adv.centraliseren": "Opent u alstublieft geen eigen interne communicatiekanalen buiten uw afdeling, maar centraliseer uw vragen richting {meldpunt}.",
    "adv.mislukt": "{id}: controleer bij de leverancier/distributeur welke patchversie geldt \u2014 zie referenties.",
    "adv.geblokt": "{id}: gegevens konden niet worden opgehaald \u2014 controleer het CVE-nummer en de beschikbaarheid van NVD/CVE Program.",
    "patch.regel": "{id}: patch beschikbaar ({prod} {fix}) \u2014 zie referenties.",
    "patch.standaardproduct": "het product",
    "tech.mislukt": "de gegevens konden niet worden opgehaald (NVD en CVE Program API niet bereikbaar of onbekend nummer) \u2014 controleer het nummer en genereer opnieuw.",
    "tech.type": "Type:", "tech.geraakt": "Geraakt:",
    "tech.cvsskop": "**CVSS-scores per kwetsbaarheid:**",
    // Sluit alleen het vetpaar: de cursivering wordt pas door de aanroeper
    // gesloten, zodat ook de vector nog binnen de cursieve regel valt.
    "tech.cvsslet": "*Let op: voor {id} is alleen CVSS {versie} beschikbaar: score **{score} ({ernst})**",
    "tech.aanvullend": "**Aanvullende informatie:**",
    "tech.geenref": "- (geen referenties gevonden)",
    "distr.kop": "**Distributeurtrackers (controleer de pakketstatus per distributie):**",
    "brief.afsluiting": "Deze berichtgeving zal worden bijgewerkt indien nieuwe informatie beschikbaar komt.",
    "brief.geadresseerden": "Deze mail is gestuurd aan: {wie}",
    "cvss.niet": "*Niet beschikbaar*",
    "impact.geen": "Een succesvolle aanval kan leiden tot overname van de getroffen {product}-dienst. Dit betekent mogelijk:\n\n- toegang tot, manipulatie of verlies van gegevens;\n- verstoring van de dienstverlening;\n- verdere toegang tot achterliggende systemen, afhankelijk van de positie en rechten van het getroffen systeem.",
    "impact.rce": "Een succesvolle aanval kan leiden tot het op afstand uitvoeren van willekeurige code op een kwetsbaar systeem, zonder autorisatiestap of gebruikersinteractie (unauthenticated remote code execution). Dit betekent mogelijk:\n\n- overname van de getroffen dienst;\n- toegang tot, manipulatie of verlies van gegevens;\n- verstoring van de dienstverlening;\n- verdere toegang tot achterliggende systemen, afhankelijk van de positie en rechten van het getroffen systeem.",
    "impact.lokaal": "Een succesvolle aanval kan {bron} leiden tot het uitvoeren van code of het uitbreiden van bevoegdheden ({rechten}, {interactie}). Dit betekent mogelijk:\n\n- overname van de dienst of uitbreiding van rechten op het systeem zelf;\n- toegang tot, manipulatie of verlies van gegevens;\n- verstoring van de dienstverlening.",
    "impact.netwerk": "vanaf het netwerk", "impact.lokaalsysteem": "lokaal op het systeem",
    "impact.rechten.n": "zonder rechten", "impact.rechten.l": "met lage rechten", "impact.rechten.h": "met hoge rechten",
    "impact.interactie.n": "zonder gebruikersinteractie", "impact.interactie.a": "met gebruikersinteractie",
    "kev.actief": "Er is actief misbruik gemeld in de CISA KEV-catalogus ({bron}, {sinds}{termijn}).",
    "kev.poc": "Er is een exploit (proof of concept) beschikbaar, maar nog geen bevestigd actief misbruik (SSVC).",
    "kev.geen": "Er is geen actief misbruik gemeld ({bron}).",
    "datum.sinds": "sinds", "datum.gemeld": "gemeld", "datum.onlangs": "onlangs",
    "datum.actiefrist": ", actiefrist {datum}",
    "epss.regel": "EPSS-inschatting: {score}{pct} \u2014 kans op misbruik in de komende 30 dagen (FIRST EPSS{model}).",
    "epss.pct": " ({pct}e percentiel)", "epss.model": ", model {datum}",
    "prod.standaard": "het betreffende product", "partij.standaard": "de leverancier",
    "meldpunt.standaard": "het CERT",
    "en.list": " en ", "lijst.ea": "e.a.",
    // Merkers voor de controle vóór verzenden: korte fragmenten die in de
    // brief voorkomen als de bijbehorende regel er is. Ze staan in het
    // briefwoordenboek en niet in UI_TEKSTEN, want de brief heeft zijn eigen
    // taalkeuze: een Engelse interface met een Nederlandse brief moet de
    // Nederlandse fragmenten zoeken. De KEV-merkers beginnen met "Er is"
    // respectievelijk "Er is geen", zodat de actieve merker geen deelstring
    // is van de geruststellende.
    "controle.merker-kev-actief": "Er is actief misbruik gemeld",
    "controle.merker-kev-geen": "Er is geen actief misbruik gemeld",
    "controle.merker-patch": "patch beschikbaar",
    "controle.merker-epss": "EPSS-inschatting",
  },
  en: {
    "kop.versie": "Version:", "kop.impact": "## Impact",
    "kop.adviezen": "## Courses of Action & Advice",
    "kop.tech": "## Technical Details", "kop.disclaimer": "## Disclaimer",
    "kwets.enkel": "vulnerability", "kwets.meer": "vulnerabilities",
    "titel.kritiek": "Critical {kwets} in {product}",
    "titel.belangrijk": "Major {kwets} in {product}",
    "lett.ankondiging": "On {datum}, {partij} announced {ledigEn}{ernstigEn} {kwets} in {product}.",
    "lett.bijnaam": " This {kwets} is known as \u201c{bijnaam}\u201d.",
    "adv.aanwezig": "Check whether {product} is present in your environment, including unexpected places (Docker images, minimal Linux installations, embedded systems).",
    "adv.nietpatchen": "If you cannot patch (immediately) yourself, restrict the reachability of the affected service and patch as soon as possible.",
    "adv.centraliseren": "Please do not open your own internal communication channels outside your department; direct your questions to {meldpunt}.",
    "adv.mislukt": "{id}: check with the vendor or distributor which patch version applies \u2014 see references.",
    "adv.geblokt": "{id}: data could not be fetched \u2014 check the CVE number and the availability of NVD/CVE Program.",
    "patch.regel": "{id}: patch available ({prod} {fix}) \u2014 see references.",
    "patch.standaardproduct": "the product",
    "tech.mislukt": "the data could not be fetched (NVD and CVE Program API unreachable or unknown number) \u2014 check the number and generate again.",
    "tech.type": "Type:", "tech.geraakt": "Affected:",
    "tech.cvsskop": "**CVSS scores per vulnerability:**",
    "tech.cvsslet": "*Note: for {id} only CVSS {versie} is available: score **{score} ({ernst})**",
    "tech.aanvullend": "**Additional information:**",
    "tech.geenref": "- (no references found)",
    "distr.kop": "**Distributor trackers (check the package status per distribution):**",
    "brief.afsluiting": "This advisory will be updated when new information becomes available.",
    "brief.geadresseerden": "This mail was sent to: {wie}",
    "cvss.niet": "*Not available*",
    "impact.geen": "A successful attack may lead to a takeover of the affected {product} service. This may mean:\n\n- access to, manipulation of or loss of data;\n- disruption of the service;\n- further access to underlying systems, depending on the position and privileges of the affected system.",
    "impact.rce": "A successful attack may lead to remote execution of arbitrary code on a vulnerable system, without an authorization step or user interaction (unauthenticated remote code execution). This may mean:\n\n- takeover of the affected service;\n- access to, manipulation of or loss of data;\n- disruption of the service;\n- further access to underlying systems, depending on the position and privileges of the affected system.",
    "impact.lokaal": "A successful attack may lead to code execution or privilege escalation {bron} ({rechten}, {interactie}). This may mean:\n\n- takeover of the service or expanded privileges on the system itself;\n- access to, manipulation of or loss of data;\n- disruption of the service.",
    "impact.netwerk": "from the network", "impact.lokaalsysteem": "locally on the system",
    "impact.rechten.n": "without privileges", "impact.rechten.l": "with low privileges", "impact.rechten.h": "with high privileges",
    "impact.interactie.n": "without user interaction", "impact.interactie.a": "with user interaction",
    "kev.actief": "Active exploitation is reported in the CISA KEV catalog ({bron}, {sinds}{termijn}).",
    "kev.poc": "An exploit (proof of concept) is available, but no confirmed active exploitation yet (SSVC).",
    "kev.geen": "No active exploitation reported ({bron}).",
    "datum.sinds": "since", "datum.gemeld": "reported", "datum.onlangs": "recently",
    "datum.actiefrist": ", deadline {datum}",
    "epss.regel": "EPSS estimate: {score}{pct} \u2014 chance of exploitation in the next 30 days (FIRST EPSS{model}).",
    "epss.pct": " ({pct} percentile)", "epss.model": ", model {datum}",
    "prod.standaard": "the product in question", "partij.standaard": "the vendor",
    "meldpunt.standaard": "the CERT",
    "en.list": " and ", "lijst.ea": "et al.",
    "controle.merker-kev-actief": "Active exploitation is reported",
    "controle.merker-kev-geen": "No active exploitation reported",
    "controle.merker-patch": "patch available",
    "controle.merker-epss": "EPSS estimate",
  },
};

const STORAGE_KEY = "advisory-writer:velden-v1";
const MEMORIZED_FIELDS = [
  "cve-input", "advisory-title", "advisory-ref", "pub-date", "prioriteit-select", "taal-select",
  "ui-taal", "brief-taal",
  "aanhef", "meldpunt", "opening", "aankondiger", "aankondiging-datum", "bijnaam",
  "impact", "handelingsperspectieven", "stroomschema", "geadresseerden", "advisory-versie", "nvd-apikey",
  "no-cache", "pdf-print",
];
const DETAILS_KEY = "__optiesOpen";

// In-memory kopie van het veldgeheugen: saveField deed voorheen per
// toetsaanslag een volledige lees-parseer-voeg-schrijf-cyclus. De cache houdt
// de data in het geheugen; per wijziging is alleen nog een setItem nodig en
// de JSON wordt één keer per paginalaad geparseerd. Write-through blijft:
// élke wijziging belandt nog direct in localStorage, de cache pakt alleen
// het herhaaldelijk herlezen en -parsen weg.
let veldenCache = null;
function veldenLezen() {
  if (veldenCache) return veldenCache;
  try { veldenCache = JSON.parse(localStorage.getItem(STORAGE_KEY)) || {}; }
  catch { veldenCache = {}; } // privémodus/blokkeercookie: werken zonder onthouden
  return veldenCache;
}

function veldenSchrijven() {
  try { localStorage.setItem(STORAGE_KEY, JSON.stringify(veldenLezen())); } catch { /* geen persistentie */ }
}

function saveField(el) {
  const data = veldenLezen();
  data[el.id] = el.type === "checkbox" ? el.checked : el.value; // checkbox: .checked, niet .value ("on")
  veldenSchrijven();
}

function restoreFields() {
  const data = veldenLezen();
  for (const id of MEMORIZED_FIELDS) {
    const el = document.getElementById(id);
    if (!el || !Object.prototype.hasOwnProperty.call(data, id)) continue;
    if (el.type === "checkbox") el.checked = !!data[id];
    else el.value = data[id];
  }
  const detailsEl = document.querySelector("details.options");
  if (detailsEl && data[DETAILS_KEY] === true) detailsEl.open = true;
}

function initFieldMemory() {
  restoreFields();
  // Laatst bewaarde waarde per veld: input én change vuren allebei op een
  // tekstveld, en zonder deze vergelijking schreef elk blur de hele staat
  // opnieuw weg.
  const vorigeVeldwaarde = new Map();
  for (const id of MEMORIZED_FIELDS) {
    const el = document.getElementById(id);
    if (!el) continue;
    // input én change vuren allebei op een tekstveld (change bij blur). Beide
    // luisteraars blijven staan (change is op sommige browsers de enige die
    // een keuzelijst meldt), maar de handler slaat over als de waarde sinds de
    // vorige keer niet is veranderd. Dat scheelt een volledige JSON.stringify
    // plus LocalStorage-schrijfactie per blur.
    const bewaarVeld = () => {
      const v = el.type === "checkbox" ? el.checked : el.value;
      if (vorigeVeldwaarde.has(el.id) && vorigeVeldwaarde.get(el.id) === v) return;
      vorigeVeldwaarde.set(el.id, v);
      saveField(el);
      queueRefresh();
    };
    el.addEventListener("input", bewaarVeld);
    el.addEventListener("change", bewaarVeld);
  }
  const detailsEl = document.querySelector("details.options");
  if (detailsEl) {
    detailsEl.addEventListener("toggle", () => {
      veldenLezen()[DETAILS_KEY] = detailsEl.open;
      veldenSchrijven();
    });
  }
  const resetBtn = $("#reset-btn");
  if (resetBtn) {
    resetBtn.addEventListener("click", () => {
      if (!confirm(T("reset.vraag"))) return;
      try { localStorage.removeItem(STORAGE_KEY); } catch { /* leeg al */ }
      veldenCache = null; // de in-memory kop moet meewissen
      clearCveCache(); // ook de CVE-fetchcache leeg: wissen = écht opnieuw
      clearEpssCache(); // idem voor de EPSS-cache
      clearKevCache(); // en de KEV-lijst, die nu in localStorage staat
      location.reload();
    });
  }
}

// ---------- Disclaimer (extern bestand of ingebouwde standaard) ----------
// Plaats een bestand 'disclaimer.md' (of 'disclaimer.txt') in de projectmap;
// de inhoud wordt dan als disclaimertekst in de advisory gebruikt.
// Let op: laden via fetch() vereist server via http(s) (bijv. python3 -m http.server).

const DISCLAIMER_FILES = ["disclaimer.md", "disclaimer.txt"];
const DEFAULT_DISCLAIMER =
  "*Deze advisory is opgesteld op basis van openbare informatie (NVD en het CVE Program). " +
  "Aan de inhoud kunnen geen rechten worden ontleend. Controleer voor de op jouw omgeving " +
  "toegesnedene pakketversies de informatie van de betreffende leverancier of distributeur.*";

// Engelse variant van de ingebouwde standaard: de briefkiesknop bepaalt
// welke van de twee meegaat (zie buildMarkdown). Een extern disclaimer.md
// is één bestand in één taal; de taalkeuze vertaalt het niet.
const DEFAULT_DISCLAIMER_EN =
  "*This advisory was compiled from public information (NVD and the CVE Program). " +
  "No rights can be derived from its contents. For the package versions specific to " +
  "your environment, consult the information of the relevant vendor or distributor.*";

let disclaimerText = null; // null = ingebouwde standaard

async function loadDisclaimer() {
  for (const fname of DISCLAIMER_FILES) {
    try {
      const res = await fetch(`./${fname}`, { cache: "no-store" });
      if (res.ok) {
        const text = (await res.text()).trim();
        if (text) {
          disclaimerText = text;
          if (disclaimerStatusEl)
            disclaimerStatusEl.textContent = T("disclaimer.geladen", { bestand: "`" + fname + "`", aantal: text.length });
          return true;
        }
      }
    } catch (e) {
      // bestand niet beschikbaar of fetch geblokkeerd (file://) — probeer volgende
    }
  }
  disclaimerText = null;
  if (disclaimerStatusEl)
    disclaimerStatusEl.textContent = T("disclaimer.standaard");
  return false;
}

// ---------- CISA KEV (Known Exploited Vulnerabilities) en SSVC ----------
// De misbruikstatus komt primair uit de NVD-respons zelf: velden
// cisaExploitAdd/cisaActionDue (KEV-opname) en metrics.ssvcV* (SSVC van de
// CISA-ADP). De KEV-feed (meerdere MB) is terugval voor CVE's zonder die
// velden en wordt alleen dan opgehaald. Is de feed niet bereikbaar, dan valt
// de KEV-status netjes weg ("status onbekend") en werkt de rest door.

const KEV_FEED_URL =
  "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json";

let kevMap = null;    // cveID -> KEV-entry; null = nog niet geladen / niet beschikbaar
// Een uitval is géén sessielijm meer: na een afkoelperiode van KEV_RETRY_MS
// wordt de volgende keer wéér geprobeerd. Zonder die cooldown kon één
// hiccup bij CISA (of één harde timeout van 30 s) de KEV-regel de rest van
// het paginabezoek laten missen, ook bij genereren tien minuten later. De
// cooldown wordt lui gecontroleerd bij binnenkomst van loadKev: verlopen,
// dan wordt kevFailed gereset en volgt een gewone poging; de AbortError van
// een afgebroken verzoek telt nog steeds nooit als uitval.
let kevFailed = false;
let kevFailedAt = 0;
const KEV_RETRY_MS = 5 * 60 * 1000;

// De KEV-feed is meerdere MB; de compacte lijst wordt daarom 24 uur in
// localStorage gecachet. Eerder stond hij een uur in sessionStorage, en dat
// betekende dat elke nieuwe browsersessie de feed opnieuw van CISA haalde:
// de TTL was korter dan de levensduur van de sessie, dus de cache werd in de
// praktijk nooit gebruikt. De bewaarde vorm is bewust minimaal — per CVE
// alleen het nummer en de KEV-datum, samen ongeveer 55 kB voor de hele
// catalogus (ruim 1.800 regels eind 2026, dertig tekens per regel)
// — want localStorage is 5 MB en wordt gedeeld met de geschiedenis
// en de staatsherstel-sleutel. Bij een volle of geblokkeerde opslag valt
// alles terug op gedrag als voorheen (netjes, zonder foutmelding).
const KEV_CACHE_KEY = "advisory-writer:kev-v2";
const KEV_TTL_MS = 24 * 60 * 60 * 1000;

function kevCacheLoad() {
  try {
    const s = JSON.parse(localStorage.getItem(KEV_CACHE_KEY));
    if (s && Array.isArray(s.entries) && Date.now() - s.ts < KEV_TTL_MS) {
      // De opgeslagen vorm is [id, datum]; kevInfo leest alleen dateAdded,
      // dus het record wordt hier weer opgebouwd.
      kevMap = new Map(s.entries.map(([id, datum]) => [id, { cveID: id, dateAdded: datum }]));
      return true;
    }
  } catch { /* geen/blokkeerde cache (privémodus, file://): opnieuw ophalen */ }
  return false;
}

function kevCacheSave() {
  try {
    const entries = [...kevMap].map(([id, v]) => [id, v.dateAdded]);
    localStorage.setItem(KEV_CACHE_KEY, JSON.stringify({ ts: Date.now(), entries }));
  } catch { /* quota bereikt: cachen overgeslagen */ }
}

// Wissen hoort bij "Velden wissen" en bij "Ververs KEV/EPSS": beide willen
// écht opnieuw ophalen, en met een cache in localStorage overleeft de oude
// lijst anders zelfs een herlaadbeurt.
function clearKevCache() {
  kevMap = null;
  kevFailed = false;
  try { localStorage.removeItem(KEV_CACHE_KEY); } catch { /* opslag kan ontbreken */ }
}

// Het optionele signaal maakt het verzoek afbreekbaar (zie achtergrondRun):
// start de gebruiker een nieuwe generatie terwijl dit verzoek loopt, dan is
// de opbouw achterhaald en wordt de download gekapt. Afbreken is géén uitval:
// kevFailed blijft uit en de volgende beurt probeert het gewoon opnieuw.
async function loadKev(signaal) {
  if (kevFailed && Date.now() - kevFailedAt >= KEV_RETRY_MS) kevFailed = false; // cooldown verlopen
  if (kevMap || kevFailed) return;
  if (kevCacheLoad()) return;      // verse cache uit deze browsersessie
  try {
    const data = await fetchJson(KEV_FEED_URL, { tries: 1, signal: signaal });
    if (Array.isArray(data.vulnerabilities)) {
      kevMap = new Map(data.vulnerabilities.map((v) => [v.cveID, v]));
      kevCacheSave();
    } else {
      kevFailed = true;
      kevFailedAt = Date.now();
    }
  } catch (e) {
    if (e.name === "AbortError") return; // afgebroken door een nieuwe generatie
    kevFailed = true; // feed niet bereikbaar: KEV-regel valt weg (tot de cooldown)
    kevFailedAt = Date.now();
  }
}

// SSVC (Stakeholder-Specific Vulnerability Categorization, CISA) wordt door
// de NVD aangeleverd als metrics.ssvcV203: exploitatiegraad, automatability
// en technische impact. De opties staan als [{ optie: waarde }, ...].
function parseSsvc(cve) {
  const m = cve.metrics || {};
  const key = Object.keys(m).find((k) => k.toLowerCase().startsWith("ssvc"));
  const data = key ? m[key]?.[0]?.ssvcData : null;
  if (!data) return null;
  const get = (optie) => (data.options || []).reduce((acc, o) => (optie in o ? o[optie] : acc), null);
  return {
    exploitatie: get("exploitation"),
    automatable: get("automatable"),
    technicalImpact: get("technicalImpact"),
  };
}

// KEV-/misbruikstatus per CVE. Eerst de gegevens die NVD zelf aanlevert
// (cisaExploitAdd/cisaActionDue en de SSVC-metrics van de CISA-ADP); pas
// daarna de KEV-feed als terugval. Retourneert null als géén bron iets weet.
function kevInfo(cve) {
  if (cve.cisaExploitAdd) {
    return { actief: true, sinds: cve.cisaExploitAdd, actiefrist: cve.cisaActionDue || null, bron: "CISA KEV" };
  }
  const ssvc = parseSsvc(cve);
  if (ssvc?.exploitatie === "active") return { actief: true, sinds: null, actiefrist: null, bron: "SSVC (CISA)" };
  if (ssvc && (ssvc.exploitatie === "poc" || ssvc.exploitatie === "public_exploited")) {
    return { actief: false, poc: true, bron: "SSVC (CISA)" };
  }
  if (ssvc?.exploitatie === "none") return { actief: false, poc: false, bron: "SSVC (CISA)" };
  const kev = kevMap?.get(cve.id);
  if (kev) return { actief: true, sinds: kev.dateAdded, actiefrist: null, bron: "CISA KEV" };
  if (kevMap) return { actief: false, poc: false, bron: "CISA KEV" };
  return null;
}

// Regeltekst voor in de advisory; null = geen bron beschikbaar, regel valt weg.
function kevStatusText(cve) {
  if (cve._fetchFailed) return null; // geen gegevens: geen misbruikclaim doen
  const info = kevInfo(cve);
  if (!info) return null;
  if (info.actief) {
    const sinds = info.sinds ? `${B("datum.sinds")} ${briefDatum(info.sinds) || info.sinds}` : B("datum.gemeld");
    const termijn = info.actiefrist ? B("datum.actiefrist", { datum: briefDatum(info.actiefrist) || info.actiefrist }) : "";
    return B("kev.actief", { bron: info.bron, sinds, termijn });
  }
  if (info.poc) return B("kev.poc");
  return B("kev.geen", { bron: info.bron });
}

// ---------- EPSS (exploitkans, FIRST) --------------------------------------
// EPSS (Exploit Prediction Scoring System) voorspelt de kans dat een CVE in
// de komende 30 dagen daadwerkelijk misbruikt wordt (0-1, met percentiel).
// Bron: de API van FIRST (https://api.first.org/data/v1/epss?cve=...), één
// gebundeld verzoek per beurt (comma-gescheiden lijst, CORS-enabled, zonder
// API-sleutel). De scores worden dagelijks ververst, dus de resultaten
// worden 24 uur in sessionStorage bewaard. Lukt het ophalen niet, dan valt
// de EPSS-regel weg (als bij de KEV-feed) en meldt alleen de statusbalk
// eenmalig dat EPSS niet beschikbaar is; de rest van de app werkt door.

const EPSS_URL = "https://api.first.org/data/v1/epss";
const EPSS_CACHE_KEY = "advisory-writer:epss-v1";
const EPSS_TTL_MS = 24 * 60 * 60 * 1000;

// { id: { score, percentile } }, ook voor "bekend, niet in model"
// ({ score: null }), zodat zoiets niet elke beurt opnieuw wordt opgevraagd.
let epssScores = null;  // null = nog niet uit sessionStorage gelezen
// Zelfde afkoelperiode als bij de KEV-feed: een uitval (of één harde
// timeout) kost de EPSS-regel vijf minuten, niet de hele browsersessie.
let epssFailed = false;
let epssFailedAt = 0;
const EPSS_RETRY_MS = 5 * 60 * 1000;

function epssLezen() {
  if (epssScores) return epssScores;
  try {
    const s = JSON.parse(sessionStorage.getItem(EPSS_CACHE_KEY));
    epssScores = s && s.scores && Date.now() - s.ts < EPSS_TTL_MS ? s.scores : {};
  } catch { epssScores = {}; } // geen/blokkeerde cache: werken zonder
  return epssScores;
}

function epssSchrijven() {
  try {
    sessionStorage.setItem(EPSS_CACHE_KEY, JSON.stringify({ ts: Date.now(), scores: epssScores || {} }));
  } catch { /* quota: cache werkt nog in het geheugen, alleen niet meer na herladen */ }
}

function clearEpssCache() {
  epssScores = null;
  epssFailed = false;
  try { sessionStorage.removeItem(EPSS_CACHE_KEY); } catch { /* al leeg */ }
}

// first.org-respons omzetten naar { id: { score, percentile, date } }.
// De live-API levert een array: data: [{ cve, epss, percentile, date }]
// (geverifieerd 22-11-2026); de objectvorm ({ "CVE-...": "0.97" } met los
// percentile-blok) zoals sommige documentatie toont, blijft als tweede tak
// ondersteund. Niet-numerieke scores worden overgeslagen en een ontbrekend
// percentiel wordt null (nooit een gok). Niet-aangeleverde CVE's komen niet
// in de uitkomst voor; laadEpss markeert die als "niet in model".
function epssUitRespons(data) {
  const out = {};
  const d = data && data.data;
  if (Array.isArray(d)) {
    for (const e of d) {
      const id = String((e && e.cve) || "").toUpperCase();
      const score = Number(e && e.epss);
      if (!id || !isFinite(score)) continue;
      const pct = Number(e.percentile);
      out[id] = { score, percentile: isFinite(pct) ? pct : null, date: e.date || null };
    }
    return out;
  }
  if (d && typeof d === "object") {
    for (const [id, rauw] of Object.entries(d)) {
      const score = Number(rauw);
      if (!isFinite(score)) continue; // API gaf iets anders dan een getal
      const pct = Number(data.percentile && data.percentile[id]);
      out[id] = { score, percentile: isFinite(pct) ? pct : null, date: null };
    }
  }
  return out;
}

// EPSS voor de gegeven CVE's: wat de 24-u-cache kent (inclusief "bekend,
// niet in model") gaat niet meer mee in het verzoek; de open nummers komen
// in één gebundelde call. Het vink "Vers ophalen" geldt hier ook: dan worden
// alle nummers opnieuw opgevraagd en de cache overschreven.
async function laadEpss(ids, signaal) {
  if (epssFailed && Date.now() - epssFailedAt >= EPSS_RETRY_MS) epssFailed = false; // cooldown verlopen
  const cache = epssLezen();
  const vers = typeof noCacheInput !== "undefined" && noCacheInput && noCacheInput.checked;
  const open = [...new Set(ids)].filter((id) => vers || !cache[id]);
  if (!open.length || epssFailed) return;
  try {
    // CVE-nummers bevatten alleen URL-veilige tekens; samenvoegen mag kaal.
    const data = await fetchJson(`${EPSS_URL}?cve=${open.join(",")}`, { tries: 2, signal: signaal });
    const nieuw = epssUitRespons(data);
    for (const id of open) cache[id] = nieuw[id] || { score: null };
    epssSchrijven();
  } catch (e) {
    if (e.name === "AbortError") return; // afgebroken: geen uitval, volgende beurt opnieuw
    epssFailed = true; // regel en badge vallen weg; status meldt het eenmalig
    epssFailedAt = Date.now();
  }
}

// EPSS-gegevens voor dit CVE, of null (onbekend, niet in model of mislukt).
function epssInfo(cve) {
  const e = epssLezen()[cve.id];
  return e && e.score != null ? e : null;
}

// Regel voor Technische Details; null laat de regel weg vallen. Nederlandse
// decimale komma; het percentiel (0-1) getoond als percentage (0,995 → 99,5e).
function epssRegelTekst(cve) {
  if (cve._fetchFailed) return null; // geen gegevens: geen kansclaim doen
  const e = epssInfo(cve);
  if (!e) return null;
  // Decimale komma in de Nederlandse brief, punt in de Engelse (rekenregel-
  // conventie zoals de EPSS-respons die zelf ook schrijft).
  const dec = (x) => (briefTaal() === "en" ? String(x) : String(x).replace(".", ","));
  const pct = e.percentile != null
    ? B("epss.pct", { pct: dec(Math.round(e.percentile * 1000) / 10) })
    : "";
  // De modeldatum uit de respons erbij (in de taal van de brief via
  // briefDatum): de EPSS-cache is maximaal 24 uur oud, dus dit is
  // nagenoeg altijd de meest recente run van het model; een respons
  // zonder datum laat het stukje weg.
  const model = e.date ? B("epss.model", { datum: briefDatum(e.date) || e.date }) : "";
  return B("epss.regel", { score: dec(e.score), pct, model });
}

// ---------- Helpers ----------

// De statusbalk is een aria-live-region (zie index.html): schermlezers
// lezen wijzigingen voor. Tijdens genereren komen meldingen in bursts
// (start, één per voltooid CVE, afloop) - onthinderd zou een schermlezer
// élke melding volledig voorlezen. Tijdens de burst wordt de regio daarom
// als busy gemarkeerd (aria-busy); schermlezers slaan updates dan over en
// na 400 ms meldingsstilte valt de vlag weg, zodat de definitieve melding
// wéér wordt voorgelezen.
let statusBusyTimer = null;
// Loopt er op dit moment een meldingsburst? Alleen dán wordt de regio busy
// gezet; een losse melding gaat er ongehinderd door (zie setStatus).
let statusBurstLoopt = false;
// Is de vlag in deze burst daadwerkelijk gezet? Alleen dan moet de tekst na
// het vrijgeven opnieuw worden toegewezen: zonder gezette vlag is er niets
// onderdrukt en dus ook niets om opnieuw aan te kondigen.
let statusBusyGezet = false;
// Laatste melding onthouden voor de taalwissel: meldingen die via een
// woordenboeksleutel zijn gezet (statusT) kunnen bij een wissel van
// interfacetaal in de nieuwe taal worden herschreven (herhaalStatus);
// samengestelde meldingen (meerdere stukken in één setStatus) blijven in
// de taal waarin ze zijn begonnen.
let statusLaatste = { msg: "", isError: false, sleutel: null, vervangers: null };
function setStatus(msg, isError = false, sleutel = null, vervangers = null) {
  statusLaatste = { msg, isError, sleutel, vervangers };
  statusEl.textContent = msg;
  // Foutstaat als klasse (was een inline style): de kleur staat in style.css
  // bij de andere statusvormgeving. De oude inline #f87171 haalde op de
  // donkere kaart 5,3:1 en was dus niet fout, maar de kleur zat op de
  // verkeerde plek (een tweede waarheid naast style.css); de klasse zet
  // hem op 7,6:1.
  if (isError) statusEl.classList.add("error");
  else statusEl.classList.remove("error");
  // Een losse melding onderdrukken heeft geen zin: bij één melding valt er
  // niets te bundelen en dus ook niets te winnen. Daarom zet alleen een
  // tweede melding binnen het venster de vlag; loopt de burst, dan blijft de
  // regio busy tot de stilte invalt en leest de schermlezer daarna alleen de
  // definitieve melding voor. Vóór deze ronde werd élke melding busy gezet,
  // waardoor ook de enige melding van een beurt afhing van wat de
  // schermlezer doet op het moment dat de vlag weer weggaat.
  if (statusBurstLoopt) { statusEl.setAttribute("aria-busy", "true"); statusBusyGezet = true; }
  statusBurstLoopt = true;
  clearTimeout(statusBusyTimer);
  statusBusyTimer = setTimeout(() => {
    statusBurstLoopt = false;
    statusEl.removeAttribute("aria-busy");
    // De tekst is gezet terwijl de regio busy was; een schermlezer die
    // updates tijdens busy overslaat heeft na het weghalen van de vlag geen
    // nieuwe mutatie om aan te kondigen. Daarom hier de laatste melding
    // opnieuw toewijzen: dat is een verse mutatie ná het vrijgeven, zodat de
    // slotmelding niet meer afhangt van wat de schermlezer met aria-busy
    // doet. Alleen wanneer de vlag in deze burst echt gezet is: bij een
    // losse melding is er niets onderdrukt en dus ook niets te herhalen.
    if (statusBusyGezet) statusEl.textContent = statusLaatste.msg;
    statusBusyGezet = false;
  }, 400);
}
function statusT(sleutel, vervangers, isError = false) {
  setStatus(T(sleutel, vervangers), isError, sleutel, vervangers);
}
function herhaalStatus() {
  const s = statusLaatste;
  if (s.sleutel) statusT(s.sleutel, s.vervangers, s.isError);
  else if (s.msg) setStatus(s.msg, s.isError);
}

// Maak een token uit het CVE-veld gelijkvormig: leestekens aan de rand af-
// kappen (geplakte "CVE-2026-123158." of een lijststreepje "-CVE-..." worden
// hierdoor alsnog herkend) en naar hoofdletters zetten.
function cleanCveToken(raw) {
  return raw.trim().replace(/^[^\w]+/, "").replace(/[^\w]+$/, "").toUpperCase();
}

// Geldige CVE-nummers uit de invoer, in volgorde van eerste verschijning en
// zonder duplicaten: hetzelfde nummer twee keer ophalen gaf twee kaarten en
// twee rijen in de CVSS-tabel.
function parseCveList(text) {
  return [...new Set(
    text.split(/[\s,;]+/).map(cleanCveToken).filter((s) => /^CVE-\d{4}-\d{4,}$/.test(s))
  )];
}

// Tokens die vermoedelijk als CVE bedoeld zijn maar het formaat niet matchen
// (typos als "2026-99999" of "CVE2026-1"), zodat die expliciet gemeld worden
// in plaats van stilzwijgend genegeerd. Ruis zonder cijfers ("en",
// "(OpenSSH)") is nooit een bedoeld CVE-nummer en wordt níet gemeld.
function discardedCveTokens(text) {
  const ids = new Set(parseCveList(text));
  return [...new Set(
    text
      .split(/[\s,;]+/)
      .map(cleanCveToken)
      .filter((t) => t && /\d/.test(t) && !ids.has(t))
  )];
}

// NVD-limiet zonder API-sleutel: 5 verzoeken per 30 s (rollend venster). De
// grens geldt per VERZOEK, niet per CVE-nummer: sinds de bundeling gaan er
// twintig nummers in één verzoek, dus 21 tot 100 nummers zijn twee tot vijf
// verzoeken en passen zonder wachttijd in het venster. De aanroeper geeft
// daarom het aantal chunks door (ceil(netIds / NVD_BATCH_MAX)) en niet het
// aantal nummers; op die telling schaalt de stap naar 6,5 s. Cachede CVE's
// tellen in geen van beide gevallen mee: die komen niet op het netwerk.
function nvdStapMs(aantalVerzoeken, heeftSleutel) {
  return !heeftSleutel && aantalVerzoeken > 5 ? 6500 : 1200;
}

// Datum/tijd in de tijdzone van de lezer (Europe/Amsterdam), niet die van de
// machine: daar stond het label "(Europe/Amsterdam)" tot nu toe bij, terwijl
// de waarden van de systeemtijdzone kwamen. Intl zet ze nu expliciet om
// (hourCycle h23, zodat het uur nooit als "24" terugkomt).
function nowNl() {
  const parts = new Intl.DateTimeFormat("nl-NL", {
    timeZone: "Europe/Amsterdam", hourCycle: "h23",
    day: "2-digit", month: "2-digit", year: "numeric", hour: "2-digit", minute: "2-digit",
  }).formatToParts(new Date());
  const g = (t) => parts.find((p) => p.type === t).value;
  return `${g("day")}-${g("month")}-${g("year")} ${g("hour")}:${g("minute")} (Europe/Amsterdam)`;
}

const NL_MONTHS = ["januari", "februari", "maart", "april", "mei", "juni",
  "juli", "augustus", "september", "oktober", "november", "december"];

const EN_MONTHS = ["January", "February", "March", "April", "May", "June",
  "July", "August", "September", "October", "November", "December"];

// Eén datumomzetting voor alle drie de taalkeuzes. Twee invoervormen worden
// met de hand omgezet en zijn daarmee onafhankelijk van de ICU-gegevens van
// de browser: "05-11-2026 16:30 (...)" (het publicatieveld) en "2026-11-05"
// (de ISO-datum uit NVD en CVE Program). Alleen iets anders gaat door
// Date/toLocaleDateString, en dat is per browser/ICU verschillend - de
// tests asserten daarom alleen op de twee expliciete vormen. De expliciete
// ISO-tak voorkomt bovendien de klassieke val van new Date("2026-11-05"):
// die leest UTC-middernacht en gaf westelijk van UTC de dag ervoor.
function datumNaarTekst(dateStr, taal) {
  const s = String(dateStr || "");
  const mnd = taal === "en" ? EN_MONTHS : NL_MONTHS;
  const dmy = s.match(/(\d{1,2})-(\d{1,2})-(\d{4})/);
  if (dmy) return `${+dmy[1]} ${mnd[+dmy[2] - 1]} ${dmy[3]}`;
  const iso = s.match(/^(\d{4})-(\d{2})-(\d{2})/);
  if (iso) return `${+iso[3]} ${mnd[+iso[2] - 1]} ${iso[1]}`;
  const d = new Date(s);
  if (!isNaN(d)) return d.toLocaleDateString(taal === "en" ? "en-GB" : "nl-NL", { day: "numeric", month: "long", year: "numeric" });
  return null;
}

// Nederlandse ingang, gebruikt door de statusbalk en de tests.
function nlDate(dateStr) {
  return datumNaarTekst(dateStr, "nl");
}

// Datumnotatie voor de brief: dezelfde omzetting, maar in de taal van de
// brief ("5 november 2026" of "5 November 2026").
function briefDatum(dateStr) {
  return datumNaarTekst(dateStr, briefTaal());
}

// Datum op de CVE-kaart: de kaart is bediening, dus volgt de interfacetaal en
// niet de brief. Zonder deze helper stond de publicatiedatum altijd in
// nl-NL-notatie, ook in een Engelse interface.
function kaartDatum(dateStr) {
  return datumNaarTekst(dateStr, uiTaal());
}

const SEVERITY_MAP = {
  LOW: { prioriteit: "Laag", badge: "low" },
  MEDIUM: { prioriteit: "Middel", badge: "medium" },
  HIGH: { prioriteit: "Hoog", badge: "high" },
  CRITICAL: { prioriteit: "Kritiek", badge: "critical" },
};

function mapSeverity(sev) {
  return SEVERITY_MAP[(sev || "").toUpperCase()] || { prioriteit: "Onbekend", badge: "unknown" };
}

// Ernstlabel op de kaart in de actieve interface-taal. De brief gebruikt
// altijd mapSeverity().prioriteit (Nederlands); de kaart volgt de taal-
// keuze van de bediening.
const ERNT_EN = { Laag: "Low", Middel: "Medium", Hoog: "High", Kritiek: "Critical", Onbekend: "Unknown" };
function ernstLabel(sev) {
  const p = mapSeverity(sev).prioriteit;
  return uiTaal() === "en" ? (ERNT_EN[p] || p) : p;
}

// Ernstlabel in de brief (CVSS-tabel en -toelichting): dezelfde tabel als
// ernstLabel, maar de briefkiesknop bepaalt de taal in plaats van de
// bediening. Een handmatig gekozen prioriteit uit het veld ("Kritiek")
// gaat er dezelfde tabel doorheen, zodat een Engelstalige brief nooit
// een Nederlandse ernst in de CVSS-cel krijgt.
function briefErnst(sev) {
  const p = mapSeverity(sev).prioriteit;
  return briefTaal() === "en" ? (ERNT_EN[p] || p) : p;
}

// De enige HTML-escape van de app: ook mdToHtml gebruikt deze
// helper (via esc), zodat er geen tweede, lichtere variant meer is die
// stilzwijgend kan afwijken. De extra " ten opzichte van de oude interne
// esc van mdToHtml is daar winst: de preview-renderer zet tekst in HTML.
const escHtml = (s) => String(s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;")
  .replace(/>/g, "&gt;").replace(/"/g, "&quot;");

// JSON-replacer die de _cached-markering uit de browseropslag houdt: die vlag
// zegt alleen tijdens de huidige generatiebeurt iets (wel/niet uit de
// CVE-fetchcache) en is in een opgeslagen staat of geschiedenisitem
// betekenisloos. De vergelijkbare _descEdit-markering blijft wél mee: een
// handmatig bewerkte beschrijving moet na herstel exact zo terugkomen als de
// gebruiker hem maakte (en "Opnieuw genereren uit velden" mag die correctie
// niet verliezen).
const jsonZonderCacheVlag = (key, value) => (key === "_cached" ? undefined : value);

// Zwaarste ernst over alle opgehaalde CVE's (bepaalt de automatische prioriteit;
// voorheen werd alleen het eerste CVE gebruikt).
const SEV_ORDER = { LOW: 1, MEDIUM: 2, HIGH: 3, CRITICAL: 4 };

function maxSeverity(list) {
  let best = "UNKNOWN";
  let n = 0;
  for (const c of list) {
    const s = String(overallSeverity(c).severity || "").toUpperCase();
    if ((SEV_ORDER[s] || 0) > n) { n = SEV_ORDER[s]; best = s; }
  }
  return best;
}

// Verwerkingsstatus van de CVE (NVD `vulnStatus` / CVE Program `state`).
// Levert { label, note } op voor afwijkende statussen, anders null.
function cveStatus(cve) {
  const st = String(cve.vulnStatus || cve._state || "").toLowerCase();
  if (st === "rejected") {
    return { label: T("status.afgewezen"), note: T("status.afgewezen.note") };
  }
  if (st === "received" || st === "awaiting analysis") {
    return { label: T("status.nogan"), note: T("status.nogan.note") };
  }
  return null;
}

function collectCvss(cve) {
  // metrics may be an object keyed by type (NVD API 2.0) or an array (legacy)
  const out = [];
  const push = (arr, version) => {
    for (const d of arr || []) out.push({ ...d, _version: version });
  };
  const m = cve.metrics;
  if (Array.isArray(m)) {
    for (const entry of m) {
      push(entry.cvssMetricV40, "4.0");
      push(entry.cvssMetricV31, "3.1");
      push(entry.cvssMetricV30, "3.0");
      push(entry.cvssMetricV2, "2.0");
    }
  } else if (m && typeof m === "object") {
    push(m.cvssMetricV40, "4.0");
    push(m.cvssMetricV31, "3.1");
    push(m.cvssMetricV30, "3.0");
    push(m.cvssMetricV2, "2.0");
  }
  return out;
}

function overallSeverity(cve) {
  // NVD API 2.0 places severity in cvssData.baseSeverity (not metric.severity).
  // Prefer the Primary metric (NVD analysis); fall back to Secondary (CNA),
  // which is the only metric available for recently-published CVEs.
  const metrics = collectCvss(cve).filter((d) => d.cvssData?.baseScore != null);
  const chosen = metrics.find((d) => d.type === "Primary") || metrics[0];
  if (chosen) {
    return {
      severity: chosen.cvssData.baseSeverity || chosen.severity || "UNKNOWN",
      score: chosen.cvssData.baseScore,
      vector: chosen.cvssData.vectorString,
      version: chosen._version,
      type: chosen.type,
      source: chosen.source,
    };
  }
  return { severity: "UNKNOWN" };
}

// --- CVSS per familie (v4.0 en v3.1 los) ---------------------------------
// Kiest binnen een CVSS-versie de Primary (NVD) metric, anders Secondary (CNA).
function pickMetric(cve, version) {
  const metrics = collectCvss(cve).filter((d) => d._version === version && d.cvssData?.baseScore != null);
  const chosen = metrics.find((d) => d.type === "Primary") || metrics[0];
  if (!chosen) return null;
  return {
    score: chosen.cvssData.baseScore,
    severity: chosen.cvssData.baseSeverity || chosen.severity || "UNKNOWN",
    vector: chosen.cvssData.vectorString,
    version,
    type: chosen.type,
    source: chosen.source,
  };
}

// Levert per CVSS-familie de gekozen metric; ontbrekend = null. v3.0 en v2.0
// worden ook meegenomen: oudere CVE's hebben vaak alleen die versies en
// toonden dan twee keer "Niet beschikbaar" terwijl er wél een score is.
function cvssByFamily(cve) {
  return {
    v4: pickMetric(cve, "4.0"),
    v31: pickMetric(cve, "3.1"),
    v30: pickMetric(cve, "3.0"),
    v20: pickMetric(cve, "2.0"),
  };
}

// Celtekst voor de CVSS-tabel in de advisory (markdown, inclusief <br> voor de
// vectorstring; de preview-renderer en de printstijl kennen die opmaak).
function cvssCell(m) {
  if (!m || m.score == null) return B("cvss.niet");
  let s = `**${m.score} (${briefErnst(m.severity)})**`;
  if (m.type) s += ` \u2014 ${m.type}`;
  if (m.vector) s += `<br>Vector: \`${m.vector}\``;
  return s;
}

function extractCwes(cve) {
  const out = new Set();
  for (const w of cve.weaknesses || []) {
    for (const d of w.description || []) {
      // Match 'CWE-<nummer>' ook binnen langere CNA-omschrijvingen
      // ("CWE-59 Improper Link Resolution..."); NVD-CWE-noinfo valt weg.
      const m = String(d.value || "").match(/CWE-\d+/i);
      if (m) out.add(m[0].toUpperCase());
    }
  }
  return [...out];
}

function versionRange(versions) {
  const aff = (versions || []).find((v) => v.status === "affected");
  if (!aff) return "";
  if (aff.lessThan) return `< ${aff.lessThan}`;
  if (aff.version) return aff.version;
  return "";
}

function extractProducts(cve) {
  const names = new Set();
  // New NVD format: affected[].affectedData[]
  for (const block of cve.affected || []) {
    for (const a of block.affectedData || []) {
      if (a.product && a.product !== "*") {
        const range = versionRange(a.versions);
        const vendor = a.vendor && a.vendor !== "*" && a.vendor !== "n/a" ? `${a.vendor} ` : "";
        const plats = (a.platforms || []).length ? ` (${a.platforms.join(", ")})` : "";
        names.add(`${vendor}${a.product}${range ? " " + range : ""}${plats}`.trim());
      }
    }
  }
  // Legacy NVD format: configurations.nodes[].cpeMatch[]
  for (const node of cve.configurations?.nodes || []) {
    const collect = (cpe) => {
      const parts = (cpe.criteria || "").split(":");
      if (parts.length > 5) {
        const vendor = parts[3];
        const product = parts[4];
        if (product && product !== "*") names.add(`${vendor} ${product}`.replace(/\bnull\b/g, "").trim());
      }
    };
    (node.cpeMatch || []).forEach(collect);
    (node.children || []).forEach((c) => (c.cpeMatch || []).forEach(collect));
  }
  return [...names];
}

// Kaal productnaam (voor de titel en de aankondigingszin), bijv. "OpenSSH".
function firstProductName(cve) {
  if (!cve) return null;
  for (const block of cve.affected || []) {
    for (const a of block.affectedData || []) {
      if (a.product && a.product !== "*") return a.product;
    }
  }
  for (const node of cve.configurations?.nodes || []) {
    for (const cm of node.cpeMatch || []) {
      const p = (cm.criteria || "").split(":")[4];
      if (p && p !== "*") return p;
    }
  }
  return null;
}

// Vendor van het eerste affected-product (default voor "aangekondigd door").
function firstVendor(cve) {
  if (!cve) return null;
  for (const block of cve.affected || []) {
    for (const a of block.affectedData || []) {
      if (a.vendor && a.vendor !== "*" && a.vendor !== "n/a") return a.vendor;
    }
  }
  return null;
}

// Meerdere producten netjes benoemen in één looptekst: "OpenSSH",
// "nginx en OpenSSL", "a, b en c"; bij vier of meer de eerste drie met "e.a.".
function benoemProducten(namen) {
  const en = B("en.list");
  if (!namen.length) return null;
  if (namen.length === 1) return namen[0];
  if (namen.length === 2) return `${namen[0]}${en}${namen[1]}`;
  if (namen.length === 3) return `${namen[0]}, ${namen[1]}${en}${namen[2]}`;
  return `${namen.slice(0, 3).join(", ")} ${B("lijst.ea")}`;
}

// Standaard-impacttekst, afgeleid uit de vector van de zwaarste CVE: een
// lokale privilege-escalatie (AV:L/PR:L) leest anders dan een RCE zonder
// rechten en zonder interactie (AV:N/PR:N/UI:N). Vectoronderdelen heten in
// CVSS v3 en v4 gelijk (AV/PR/UI); de afkortingen in de vectorstring zijn in
// beide versies één letter (N, L, H).
function impactFromCvss(cves, productNaam) {
  const s = maxSeverity(cves);
  const ergste = cves.find((c) => String(overallSeverity(c).severity).toUpperCase() === s) || cves[0];
  const vector = (ergste && overallSeverity(ergste).vector) || "";
  const waarde = (k) => (vector.match(new RegExp(`(?:^|/)${k}:(\\w+)`)) || [])[1];
  const pr = waarde("PR");
  const ui = waarde("UI");
  const remote = waarde("AV") === "N";
  const rechten = !pr || pr === "N" ? B("impact.rechten.n") : pr === "L" ? B("impact.rechten.l") : B("impact.rechten.h");
  const interactie = !ui || ui === "N" ? B("impact.interactie.n") : B("impact.interactie.a");
  if (!vector) return B("impact.geen", { product: productNaam });
  if (remote && pr === "N" && ui === "N") return B("impact.rce");
  const bron = remote ? B("impact.netwerk") : B("impact.lokaalsysteem");
  return B("impact.lokaal", { bron, rechten, interactie });
}

// Vaste versie waarbeneden het product getroffen is (patchversie), bijv. "10.6p2".
// NVD gebruikt soms "*" als placeholder voor lessThan; dat is geen versie.
function fixedVersion(cve) {
  for (const block of cve.affected || []) {
    for (const a of block.affectedData || []) {
      const aff = (a.versions || []).find((v) => v.status === "affected" && v.lessThan && v.lessThan !== "*");
      if (aff) return aff.lessThan.replace(/^\s*\(.*?\)\s*/, "");
    }
  }
  return null;
}

// Patchregel per CVE: gebruikt het product van DIT CVE, niet dat van het
// eerste CVE — bij gemengde advisories (bijv. nginx + OpenSSL) klopte de
// productnaam anders niet. De fallbackProduct (titelproduct) wordt alleen
// gebruikt als dit CVE zelf geen productnaam heeft.
function patchLine(cve, fallbackProduct) {
  const fix = fixedVersion(cve);
  if (!fix) return null;
  const prod = firstProductName(cve) || fallbackProduct || B("patch.standaardproduct");
  return B("patch.regel", { id: cve.id, prod, fix });
}

// ---------- Taal van de CVE-beschrijvingen -------------------------------
// Een CVE-respons bevat per beschrijving een taaltag; de NVD levert waar
// beschikbaar meerdere talen mee (naast het Engelse CNA-exemplaar soms een
// NVD-vertaling), en de CNA-backstop levert wat de CNA zelf aanlevert - bij
// Nederlandstalige CNAs soms gewoon Nederlands. Deze voorkeur gaat daarom
// alleen over de opgehaalde beschrijving, op de kaart en in Technische
// Details; de brief heeft haar eigen keuze (#brief-taal) en de
// bediening de zijne (#ui-taal). Een handmatig bewerkte
// beschrijving gaat altijd boven élke taalkeuze.
function taalVoorkeur() {
  const v = (typeof taalSelect !== "undefined" && taalSelect && taalSelect.value) || "auto";
  if (v === "nl" || v === "en") return v;
  // "auto": volg de taal van de browser (nl-* → Nederlands, anders Engels).
  const nav = (typeof navigator !== "undefined" && navigator && navigator.language) || "";
  return String(nav).toLowerCase().replace("_", "-").startsWith("nl") ? "nl" : "en";
}

// Het beschrijvingsexemplaar voor de voorkeurstaal, of null bij een lege
// lijst. De valroute is bewust kort en voorspelbaar: eerst een exacte tag
// (genormaliseerd, zodat "en-US" onder "en" valt), dan dezelfde hoofdtalige
// (nl-BE telt voor "nl"), dan het Engelse exemplaar als wereldwijde
// standaard, en anders de eerste beschrijving. Die laatste stap is precies
// de oude vaste valroute, zodat een CVE zonder énige NL-beschrijving er bij
// voorkeur "nl" op precies hetzelfde uitkomt als voorheen.
function kiesBeschrijving(descriptions, voorkeur) {
  const d = Array.isArray(descriptions) ? descriptions : [];
  if (!d.length) return null;
  const norm = (x) => String(x || "").toLowerCase().replace("_", "-");
  const basis = (x) => norm(x).split("-")[0];
  const taaltalig = (x) => x && typeof x === "object" && !!String(x.value || "").trim();
  return d.find((x) => taaltalig(x) && norm(x.lang) === voorkeur)
    || d.find((x) => taaltalig(x) && basis(x.lang) === voorkeur)
    || d.find((x) => taaltalig(x) && basis(x.lang) === "en")
    || d.find(taaltalig)
    || null;
}

function bestDescription(cve) {
  // Een handmatig bewerkte beschrijving (op de CVE-kaart) heeft voorrang.
  if (cve._descEdit && cve._descEdit.trim()) return cve._descEdit.trim();
  const d = kiesBeschrijving(cve.descriptions, taalVoorkeur());
  return (d && d.value) || "(geen beschrijving beschikbaar)";
}

function bestReferences(cve) {
  // Vendor Advisory / Patch tags first, cap at 6
  const score = (r) => (r.tags || []).includes("Vendor Advisory") ? 0
    : (r.tags || []).includes("Patch") ? 1
    : (r.tags || []).includes("Third Party Advisory") ? 2 : 3;
  return [...(cve.references || [])]
    .sort((a, b) => score(a) - score(b))
    .slice(0, 6);
}

// Opslagvariant van de referenties voor compactAdvisory: de zes die de
// advisory zelf toont (bestReferences), plus de eventuele
// extra-trackerreferenties (Rocky/Arch). Die overleven de kap van zes
// anders niet als ze erbuiten vallen, terwijl de distributeurregel er wél
// een link op bouwt — zonder deze aanvulling verdwijnt zo'n link na
// geschiedenisherstel. De Set werkt op objectidentiteit: wat al in de basis
// zat, komt niet twee keer mee.
function referentiesVoorOpslag(c) {
  const basis = bestReferences(c);
  const extra = (c.references || []).filter((r) => isExtraTrackerUrl(r.url));
  return [...new Set([...basis, ...extra])];
}

// Compacte kopie van een CVE voor de browseropslag (geschiedenis én
// staatsherstel): een volledige NVD-record is tienduizenden tekens, waarvan
// de bouwer en de kaart het grootste deel nooit gebruiken — references
// (soms honderden regels), beschrijvingen in elke taal en analytische
// velden als dateModified en evaluations. De kopie bevat precies wat
// buildMarkdown en renderCveCards nodig hebben: identiteit en status, de
// CVSS-metrics, weaknesses, affected/configurations (product en patch),
// publicatiedatum en de KEV-velden. Referenties worden gekapt op dezelfde
// zes die de advisory zelf toont (bestReferences), aangevuld met de
// eventuele extra-trackerreferenties (referentiesVoorOpslag), en
// beschrijvingen tot het Engelse exemplaar, het eerste én het exemplaar van
// de huidige taalkeuze (de valroute van bestDescription; de taalkeuze-mee-
// name zorgt dat een na geschiedenisherstel met voorkeur "nl" gebouwde
// advisory alsnog op Engels terugvalt als de NL-beschrijving werd wegge-
// compact). De originele objecten in de CVE-fetchcache blijven onaangeroerd: het is
// een níeuw object, alleen de sub-arrays worden gedeeld (nooit gemuteerd).
// Opgeslagen compacte items herstellen exact dezelfde advisory: herhaalde
// compactie (bijv. kopiëren ná een herstel) levert opnieuw exact hetzelfde
// object op.
// Configurations zijn het grootste deel van een NVD-record: elke cpeMatch
// draagt een matchCriteriaId, een vulnerable-vlag en versie-bereiken, en
// grote CVE's hebben er honderden. De bouwer en de kaart lezen alleen de
// criteria (extractProducts en firstProductName splitsen die op ":"), en de
// patchversie komt uit affected, niet hier. Wat overblijft is de boomvorm
// met de criteria; de rest is ballast in de 5 MB van LocalStorage. De
// functie is idempotent, zodat herhaalde compactie (bijv. kopiëren ná een
// herstel) exact hetzelfde object oplevert.
function compactConfigurations(cfg) {
  const knip = (n) => {
    const uit = { cpeMatch: (n.cpeMatch || []).map((m) => ({ criteria: m.criteria })).filter((m) => m.criteria) };
    const kinderen = (n.children || []).map(knip);
    if (kinderen.length) uit.children = kinderen;
    return uit;
  };
  return { nodes: ((cfg && cfg.nodes) || []).map(knip) };
}

// De metrics zijn na de configuratie-ingreep het grootste veld: elke CVE
// draagt alle CVSS-varianten met de volledige cvssData (elke subscore, de
// vector, de bron-tijdlijn). collectCvss, overallSeverity en pickMetric lezen
// alleen type, source, severity, cvssData.baseScore, cvssData.baseSeverity en
// cvssData.vectorString. De vorm blijft exact de NVD-vorm, zodat elke lezer
// ongewijzigd werkt; alleen de ongebruikte sleutels vallen weg. Sleutels die
// geen cvssMetric zijn (metrics.ssvcV203, waar parseSsvc op zoekt) blijven
// onaangeroerd staan.
function compactMetric(d) {
  if (!d || typeof d !== "object") return d;
  const uit = {};
  for (const k of ["type", "source", "severity"]) if (d[k] !== undefined) uit[k] = d[k];
  if (d.cvssData && typeof d.cvssData === "object") {
    const cd = {};
    for (const k of ["baseScore", "baseSeverity", "vectorString"]) {
      if (d.cvssData[k] !== undefined) cd[k] = d.cvssData[k];
    }
    uit.cvssData = cd;
  }
  return uit;
}

function compactMetrics(m) {
  if (!m || typeof m !== "object") return m;
  if (Array.isArray(m)) return m.map(compactMetrics);
  const uit = {};
  for (const [k, v] of Object.entries(m)) {
    uit[k] = /^cvssMetric/i.test(k) && Array.isArray(v) ? v.map(compactMetric) : v;
  }
  return uit;
}

function compactAdvisory(c) {
  if (c._fetchFailed) return { id: c.id, _fetchFailed: true }; // mislukte stub: niets te compacteren
  const d = Array.isArray(c.descriptions) ? c.descriptions : [];
  // Eerste beschrijving, het Engelse exemplaar en het exemplaar van de
  // huidige taalkeuze (de volgorde van d blijft voorop staan, zodat
  // herhaalde compactie — bijv. kopiëren ná een herstel — exact hetzelfde
  // object oplevert; de taalknop is een identiek object uit dezelfde lijst,
  // dus de Set voegt niets toe als de keuze al meekwam). bestDescription
  // kiest daarbinnen zelf per taal, dus de advies-tekst is
  // volgorde-onafhankelijk en taal-bestendig binnen één voorkeur.
  const besch = [...new Set([d[0], d.find((x) => x && x.lang === "en"),
    kiesBeschrijving(d, taalVoorkeur())].filter(Boolean))];
  const uit = {
    id: c.id,
    descriptions: besch,
    references: referentiesVoorOpslag(c), // max 6 + extra-trackers, Vendor Advisory/Patch eerst
    metrics: compactMetrics(c.metrics),
    weaknesses: c.weaknesses,
    affected: c.affected,
    configurations: compactConfigurations(c.configurations),
    published: c.published,
    vulnStatus: c.vulnStatus,
    cisaExploitAdd: c.cisaExploitAdd,
    cisaActionDue: c.cisaActionDue,
    _source: c._source,
    _state: c._state,
  };
  if (c._descEdit != null) uit._descEdit = c._descEdit; // handmatige beschrijving blijft
  for (const k of Object.keys(uit)) if (uit[k] === undefined) delete uit[k];
  return uit;
}

// Referenties per CVE groeperen met een totaalplafond: drie CVE's konden
// samen ~18 links in één platte lijst opleveren, waar de voorbeeldadvisories
// een korte, gegroepeerde lijst laten zien. Max PER_CVE per CVE, maximaal
// TOTAAL in de hele advisory; dubbele URL's (vanwege de vele NVD
// third-party-advisories) blijven één keer over.
function groepeerReferenties(list) {
  const PER_CVE = 4;
  const TOTAAL = 10;
  const seen = new Set();
  const groups = [];
  let used = 0;
  for (const c of list) {
    if (c._fetchFailed || used >= TOTAAL) continue;
    const fresh = bestReferences(c).filter((r) => r.url && !seen.has(r.url));
    const take = fresh.slice(0, Math.min(PER_CVE, TOTAAL - used));
    for (const r of take) seen.add(r.url);
    used += take.length;
    if (take.length) groups.push({ id: c.id, refs: take });
  }
  return groups;
}

// ---------- Distributeurtrackers ----------
// Standaardcontrolelinks per CVE-nummer bij de zeven Linux-distributie-
// trackers met een vast URL-formaat (vormen live geverifieerd 22-11-2026,
// Alpine 26-11-2026): Debian en Ubuntu houden het nummer zoals het is, Red
// Hat gebruikt kleine letters. SUSE laat het nummer staan met afsluitende
// slash (canonical vorm; een aangevraagde slash-vorm werkt daar ook). Let
// op: een distributeur die een CVE niet volgt, geeft op zo'n link een 404 -
// dat is géén fout van de link, maar het antwoord van de tracker. De links
// doen zelf geen uitspraak over de pakketstatus in de omgeving van de lezer;
// ze zijn het startpunt van de controle die de patchregel al aanraadt.
// Uitbreidingsronde erbij: Amazon Linux via ALAS met .html-achtervoegsel
// (live geverifieerd: alas.aws.amazon.com/cve/html/CVE-2024-6387.html toont
// de platformstatus-tabel per release). Fedora via de officiële CVE-website
// cve.fedoraproject.org — dat is een JavaScript-app met hash-route #/cve/<id>
// (oudere lookaside-tracker is buiten gebruik; de route is de officiële
// per-CVE-pagina van die website). Een route-wijziging is daar dus één regel.
const DISTRIBUTEUR_TRACKERS = [
  ["Debian", (id) => `https://security-tracker.debian.org/tracker/${id}`],
  ["Ubuntu", (id) => `https://ubuntu.com/security/${id}`],
  ["Red Hat", (id) => `https://access.redhat.com/security/cve/${id.toLowerCase()}`],
  ["SUSE", (id) => `https://www.suse.com/security/cve/${id}/`],
  ["Fedora", (id) => `https://cve.fedoraproject.org/#/cve/${id}`],
  ["Amazon Linux", (id) => `https://alas.aws.amazon.com/cve/html/${id}.html`],
  // Uitbreiding: Alpine. De eerdere uitzetting "geen
  // per-CVE-pagina" gold voor de secdb (alleen YAML-overzichten per
  // release), maar de Alpine Security Tracker heeft die wél: per CVE toont
  // die pagina de pakketstatus per branch (live geverifieerd 26-11-2026 aan
  // CVE-2024-6387: "fixed" per release). Daarmee telt de vaste set zeven.
  ["Alpine", (id) => `https://security.alpinelinux.org/vuln/${id}`],
];

// Extra distributeurlinks uit de NVD-referenties zelf:
// distributeurs buiten de vaste set die een per-CVE-URL met het eigen
// nummer in de referenties van dít CVE hebben, verdienen een extra
// vermelding — zo'n referentie bestaat immers alleen als de distributeur
// het nummer volgt. Patronen live waargenomen in NVD-referenties
// (26-11-2026): Rocky Linux via sig-security.rocky.page en Arch Linux via
// security.archlinux.org. Groeironde 28-11-2026 erbij: **Amazon (ALAS-
// console)**, explore.alas.aws.amazon.com/<CVE>.html — de moderne ALAS-
// pagina, live waargenomen als NVD-referentie bij CVE-2024-6387 (naast de
// oude alas-vorm uit de vaste set), en **Oracle Linux** via
// linux.oracle.com/cve/<CVE>.html (pagina live geverifieerd 28-11-2026 aan
// CVE-2024-6387: per-release ELSA-errata-tabel; als NVD-referentie duikt de
// URL op bij CVE's met Oracle-aanvulling). Omdat alleen écht gerefereerde
// URLs worden getoond, is een patroon dat nooit in de referenties verschijnt
// kosteloos meedoen: een hit is per definitie een link die NVD zelf plaatste.
// Een URL met een ander CVE-nummer dan het eigen (referenties kunnen over
// gerelateerde nummers gaan) telt niet mee; een nieuwe distributeur is één
// regel in onderstaande lijst. AlmaLinux blijft buiten beeld (alleen
// mailinglijst- en GitHub-referenties, geen per-CVE-pagina) en openSUSE
// heeft geen eigen per-CVE-URL: de Leap-/Tumbleweed-status staat op de
// SUSE-pagina uit de vaste set.
const EXTRA_TRACKERS = [
  ["Rocky Linux", /^https?:\/\/sig-security\.rocky\.page\/issues\/(CVE-\d{4}-\d{4,})\/?$/i],
  ["Arch Linux", /^https?:\/\/security\.archlinux\.org\/(CVE-\d{4}-\d{4,})$/i],
  ["Amazon (ALAS-console)", /^https?:\/\/explore\.alas\.aws\.amazon\.com\/(CVE-\d{4}-\d{4,})\.html$/i],
  ["Oracle Linux", /^https?:\/\/linux\.oracle\.com\/cve\/(CVE-\d{4}-\d{4,})\.html$/i],
];

function isExtraTrackerUrl(url) {
  return EXTRA_TRACKERS.some(([, re]) => re.test(String(url || "")));
}

// De extra links per CVE: "Naam URL" per gevonden tracker, dedup per naam,
// in de volgorde van de referenties; puur op de eigen CVE-referenties.
function extraTrackers(cve) {
  const out = [];
  const gezien = new Set();
  for (const r of cve.references || []) {
    for (const [naam, re] of EXTRA_TRACKERS) {
      const m = re.exec(String(r.url || ""));
      if (m && m[1].toUpperCase() === cve.id && !gezien.has(naam)) {
        gezien.add(naam);
        out.push(`${naam} ${r.url}`);
      }
    }
  }
  return out;
}

// Eén regel per CVE (max 3: daarboven wordt de blok langer dan hij nuttig
// is): eerst de vaste zeven links, daarna de eventuele extra's uit de
// referenties. CVE's zonder opgehaalde gegevens overslaan: een trackerlink
// bij een nummer waarvan de gegevens ontbreken, is raden.
function distributeurRegels(list) {
  return list
    .filter((c) => !c._fetchFailed)
    .slice(0, 3)
    .map((c) => `- ${c.id}: ${[
      ...DISTRIBUTEUR_TRACKERS.map(([naam, fn]) => `${naam} ${fn(c.id)}`),
      ...extraTrackers(c),
    ].join(" \u00b7 ")}`);
}

// ---------- Fetching ----------

// ---------- CVE-fetchcache (sessionStorage) ----------
// Elke generatie haalde álle CVE's opnieuw op: één nummer toevoegen aan een
// bestaande advisory kostte daarmee een volledige her-download en riskeerde
// zonder API-sleutel het 30s-limietvenster van NVD. Opgehaalde CVE-gegevens
// worden daarom één uur per browsersessie gecachet (zelfde TTL als de
// KEV-feed). Vink "Vers ophalen" aan of wis de velden om de cache te omzeilen.

const CVE_CACHE_KEY = "advisory-writer:cve-cache-v1";
const CVE_TTL_MS = 60 * 60 * 1000;
let cveCache = null; // lazisch geladen: { id: { ts, cve } }

function cveCacheRead() {
  if (cveCache) return cveCache;
  try { cveCache = JSON.parse(sessionStorage.getItem(CVE_CACHE_KEY)) || {}; }
  catch { cveCache = {}; } // geen/blokkeerde cache: werken zonder
  return cveCache;
}

// Verse cache-entry voor dit CVE-nummer, anders null.
function cveCacheGet(id) {
  const e = cveCacheRead()[id];
  return e && Date.now() - e.ts < CVE_TTL_MS ? e.cve : null;
}

function cveCacheSet(id, cve) {
  const c = cveCacheRead();
  c[id] = { ts: Date.now(), cve };
  try { sessionStorage.setItem(CVE_CACHE_KEY, JSON.stringify(c)); }
  catch { /* quota bereikt: cache werkt nog in het geheugen, alleen niet meer na herladen */ }
}

function clearCveCache() {
  cveCache = {};
  try { sessionStorage.removeItem(CVE_CACHE_KEY); } catch { /* al leeg */ }
}

// Welke CVE's de facto het netwerk opgaan: cachede hits vallen buiten de
// set en komen direct uit fetchCve terug. Het veld 'count' is het aantal
// nummers dat het netwerk opgaat; de aanroeper deelt dat door
// NVD_BATCH_MAX om het aantal VERZOEKEN te bepalen, en dat aantal bepaalt de
// stapgrootte (zie nvdStapMs). Tot vóór de bundeling waren de waarden tevens
// vertraging-indexen (0, 1, 2, ...); sinds de chunkvertraging de chunkindex
// gebruikt, is die index een overblijfsel en is een Set toereikend.
function netIndexen(ids, useCache) {
  const net = new Set();
  for (const id of ids) {
    if (!(useCache && cveCacheGet(id))) net.add(id);
  }
  return { net, count: net.size };
}

// Harde bovengrens per poging: zonder timeout zou een hangende verbinding
// (geen respons, geen fout) de genereerbeurt oneindig laten wachten. 30 s is
// royaal: de KEV-feed is meerdere MB en mag over een trage verbinding tijd
// kosten. De grens dekt de tijd tot de respons binnenkomt; de body-parsing
// daarna niet. Een timeout wordt als onherstelbaar beschouwd (noRetry): als
// er 30 seconden lang niets binnenkwam, wordt het binnen een retry-vertraging
// van enkele seconden ook niet beter — de NVD-catch valt dan af op het CVE
// Program, EPSS en KEV laten hun regel weg zoals bij elke andere uitval.
const FETCH_TIMEOUT_MS = 30000;

// Timeoutsignaal voor fetchJson. Waar de omgeving het kent (Chrome 116+,
// Firefox 124+, Safari 17.4+, Node 20+) breekt AbortSignal.timeout het
// verzoek zelf af, zodat een hangende verbinding geen open socket en geen
// lopende request achterlaat. Kent de omgeving het niet (oudere browser, de
// vm-sandbox van de suite), dan valt fetchJson terug op de oude
// wedloop-timer: dezelfde harde grens, maar zonder annulering.
function timeoutSignaal(ms) {
  if (!ms || typeof AbortSignal === "undefined" || typeof AbortSignal.timeout !== "function") return null;
  try { return AbortSignal.timeout(ms); } catch { return null; }
}

// Met beperkte retry/backoff: de NVD-API geeft bij drukte regelmatig 429/503.
// Optioneel signal: een afgebroken verzoek (AbortError) is een bewuste keus
// van de app zelf, geen netwerkstoring — daarop wordt niet opnieuw geprobeerd.
async function fetchJson(url, { tries = 3, baseDelay = 1200, headers = {}, signal, timeoutMs = FETCH_TIMEOUT_MS } = {}) {
  const maakTimeoutFout = () => Object.assign(
    new Error(`geen respons binnen ${Math.round(timeoutMs / 1000)} s (timeout)`),
    { noRetry: true }
  );
  let lastErr;
  for (let i = 0; i < tries; i++) {
    let timer = null;
    const tijdSignaal = timeoutSignaal(timeoutMs);
    try {
      // Eerst het annulerende pad: het timeoutsignaal gaat mee met het
      // verzoek (gecombineerd met het signaal van de aanroeper, zodat een
      // nieuwe generatie én de harde grens allebei werken). Kan de omgeving
      // een aanroepersignaal niet combineren (AbortSignal.any ontbreekt),
      // dan wint het signaal van de aanroeper en blijft de oude wedloop
      // staan: een afbreekbare achtergrondrun mag niet stilzwijgend
      // onafbreekbaar worden. Zonder AbortSignal.timeout geldt de wedloop
      // altijd.
      let res;
      // Let op: typeof beschermt alleen tegen een ongedeclareerde variabele,
      // niet tegen een property daarvan. Zonder de eerste helft werpt
      // typeof AbortSignal.any een ReferenceError zodra AbortSignal zelf
      // ontbreekt (oudere browser, vm-sandbox van de suite).
      const kanCombineren = !signal
        || (typeof AbortSignal !== "undefined" && typeof AbortSignal.any === "function");
      if (tijdSignaal && kanCombineren) {
        res = await fetch(url, { headers, signal: signal ? AbortSignal.any([signal, tijdSignaal]) : tijdSignaal });
      } else {
        res = await new Promise((resolve, reject) => {
          if (timeoutMs) {
            timer = setTimeout(() => reject(maakTimeoutFout()), timeoutMs);
          }
          fetch(url, { headers, signal }).then(resolve, reject);
        });
      }
      // 429: het NVD-venster van 30 s is binnen de retry-vertragingen niet
      // geleegd, dus doelloos opnieuw proberen overslaan en direct een
      // heldere melding geven (API-sleutel lost het op).
      if (res.status === 429) {
        throw Object.assign(
          new Error("HTTP 429 — NVD-limiet bereikt; voeg een API-sleutel toe voor meer CVE's tegelijk"),
          { noRetry: true }
        );
      }
      if (!res.ok) {
        // 4xx is een permanente fout (typo, onbekend nummer, ongeldige
        // API-sleutel): opnieuw proberen binnen enkele seconden lost die niet
        // op, dus niet doen - de aanroeper valt meteen terug. 5xx is
        // vluchtig (NVD-hiccup): die gaat door naar de retry hieronder.
        throw Object.assign(new Error(`HTTP ${res.status}`), { noRetry: res.status < 500 });
      }
      return await res.json();
    } catch (e) {
      lastErr = e;
      // Een afgebroken verzoek is twee dingen: het eigen timeoutsignaal (de
      // harde grens, geen netwerkstoring, dus niet opnieuw proberen) of het
      // signaal van de aanroeper (bewuste keuze van de app). Het eerste is
      // aan de orde zodra het timeoutsignaal afging en de aanroeper niet.
      if (tijdSignaal && tijdSignaal.aborted && !(signal && signal.aborted)) throw maakTimeoutFout();
      // AbortSignal.timeout breekt af met een DOMException "TimeoutError" en
      // geeft daarmee dezelfde harde grens aan; alleen de melding zou dan de
      // Engelse tekst van de DOMException zijn. Daarom de eigen timeoutfout
      // (met de Nederlandse melding) in plaats van de ruwe fout.
      if (e.name === "TimeoutError") throw maakTimeoutFout();
      // Een afbreking door de aanroeper (AbortError) is een bewuste keus van de
      // app, geen netwerkstoring: geen retry.
      if (e.noRetry || e.name === "AbortError") throw e;
      if (i < tries - 1) await new Promise((r) => setTimeout(r, baseDelay * (i + 1)));
    } finally {
      if (timer) clearTimeout(timer);
    }
  }
  throw lastErr;
}

async function fetchNvd(cveId) {
  const key = apiKeyInput.value.trim();
  const data = await fetchJson(
    `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=${cveId}`,
    // Optionele API-sleutel: verhoogt de limiet van 5 naar 50 requests/30 s.
    { headers: key ? { apiKey: key } : {} }
  );
  if (!data.vulnerabilities?.length) throw new Error("niet gevonden in NVD");
  return data.vulnerabilities[0].cve;
}

// Gebundelde variant van fetchNvd: één verzoek voor meerdere nummers via de
// parameter cveIds (comma-gescheiden; de API staat er 100 toe, NVD
// Developers - Vulnerability API). Het chunkplafond van de aanroeper is
// lager: elke CVE-record is tienduizenden tekens en één respons moet binnen
// de harde timeout van 30 s passen. Wat NVD niet teruggeeft, ontbreekt in
// de Map; de aanroeper (generateUitvoeren) valt daarop terug op fetchCve
// per nummer, dus de uitvalafhandeling (CVE Program-backstop, "niet
// gevonden") is identiek aan de route van toen. Het bundelgedrag bij
// onbekende nummers is live geverifieerd (25-11-2026): een chunk met één
// onbekend nummer ernaast geeft 200 met uitsluitend de gevonden nummers —
// één typo laat de hele bundel dus niet falen, alleen dat ene nummer
// betaalt de terugval — en een chunk met uitsluitend onbekende nummers
// geeft 200 met een lege vulnerabilities-lijst.
const NVD_BATCH_MAX = 20;

async function fetchNvdBatch(cveIds) {
  const key = apiKeyInput.value.trim();
  const data = await fetchJson(
    `https://services.nvd.nist.gov/rest/json/cves/2.0?cveIds=${cveIds.join(",")}`,
    // Optionele API-sleutel: verhoogt de limiet van 5 naar 50 requests/30 s.
    { headers: key ? { apiKey: key } : {} }
  );
  const out = new Map();
  for (const v of data.vulnerabilities || []) {
    const id = v?.cve?.id;
    if (id) out.set(String(id).toUpperCase(), v.cve);
  }
  return out;
}

function normalizeCnaMetrics(cna) {
  // CVE JSON 5.x: containers.cna.metrics is an ARRAY of objects keyed
  // cvssV4_0 / cvssV3_1 / cvssV3_0 / cvssV2_0 (underscores!), not the
  // NVD-style cvssMetricV31 object. Normalise to the NVD shape so that
  // collectCvss()/overallSeverity() work identically for both sources.
  const out = {};
  const KEYMAP = {
    cvssV4_0: "cvssMetricV40", cvssV40: "cvssMetricV40",
    cvssV3_1: "cvssMetricV31", cvssV31: "cvssMetricV31",
    cvssV3_0: "cvssMetricV30", cvssV30: "cvssMetricV30",
    cvssV2_0: "cvssMetricV2", cvssV20: "cvssMetricV2",
  };
  const entries = Array.isArray(cna.metrics) ? cna.metrics : [cna.metrics].filter(Boolean);
  for (const entry of entries) {
    for (const [key, target] of Object.entries(KEYMAP)) {
      if (entry[key]) (out[target] ||= []).push({ type: "Primary", source: "CNA", cvssData: entry[key] });
    }
  }
  return out;
}

async function fetchCveProgram(cveId) {
  const data = await fetchJson(`https://cveawg.mitre.org/api/cve/${cveId}`);
  const cna = data.containers?.cna || {};
  // Normalise into an NVD-like shape
  return {
    id: cveId,
    // CVE JSON 5.x: publicatiedatum staat in cveMetadata.datePublished
    // ('timePublished' is het oude 4.x-veld en bestaat in 5.x niet meer).
    published: data.cveMetadata?.datePublished || data.timePublished,
    descriptions: (cna.descriptions || []).map((d) => ({ lang: d.lang, value: d.value })),
    weaknesses: cna.problemTypes?.length
      ? [{
          // CNA-levert 'cweId' en een losse 'description' (geen 'value');
          // de normalisatie kiest cweId eerst, extractCwes() is de vangnet
          // voor lange omschrijvingen zonder cweId-veld.
          description: cna.problemTypes
            .flatMap((p) => p.descriptions || [])
            .map((d) => ({ value: d.cweId || d.description || d.value })),
        }]
      : [],
    metrics: normalizeCnaMetrics(cna),
    references: (cna.references || []).map((r) => ({ url: r.url, tags: r.tags || [] })),
    // CVE JSON 5.x gebruikt 'product'; het oude 4.x-formaat gebruikte 'name'.
    // Beide accepteren en normaliseren naar de NVD-vorm, anders blijven
    // titel/productnamen bij de fallback leeg.
    affected: (cna.affected || []).map((block) => ({
      affectedData: [{ vendor: block.vendor, product: block.product || block.name, versions: block.versions }],
    })),
    _state: data.cveMetadata?.state,
    _source: "CVE Program API",
  };
}

async function fetchCve(cveId) {
  // Cache only op verzoek overslaan (vink "Vers ophalen"); anders eerst
  // kijken of we dit CVE al eerder deze sessie hebben opgehaald.
  const noCache = typeof noCacheInput !== "undefined" && noCacheInput && noCacheInput.checked;
  if (!noCache) {
    const hit = cveCacheGet(cveId);
    if (hit) { hit._cached = true; return hit; }
  }
  let cve;
  try {
    cve = await fetchNvd(cveId);
    cve._source = "NVD";
  } catch (e) {
    statusT("status.nvd-poging", { id: cveId, reden: e.message });
    cve = await fetchCveProgram(cveId);
  }
  // Alleen een echte NVD-uitkomst cachen; een _cached-vlag van een eerdere
  // hit hoort niet in het opgeslagen exemplaar. De CVE Program-uitkomst is
  // een terugval, geen succes: werd die gecachet, dan serveerde de cache een
  // uur lang de uitgeklede record en deed "Probeer opnieuw" niets, want de
  // cache-hit kwam vóór elk nieuw NVD-verzoek. De CNA-API heeft geen
  // snelheidslimiet, dus opnieuw ophalen kost daar niets.
  delete cve._cached;
  if (cve._source === "NVD") cveCacheSet(cveId, cve);
  return cve;
}

// ---------- Stroomschema-afbidding ----------
// Optioneel afbeeldingsveld onder de Handelingsperspectieven & Adviezen: een
// eigen proces- of beslissingsplaatje (URL, bijv. vanaf het intranet). Een
// kaal URL'tje krijgt de markdown-afbeeldingsnotatie; een volledig blok
// ![bijschrift](url) wordt als zodanig overgenomen (dan is het bijschrift
// vrij te kiezen). Leeg blijft de output byte-voor-byte zoals voorheen. In
// de preview en de printdialoog is het beeld echt te zien; de jsPDF-
// tekstexport zet "bijschrift: url" als regel, want jsPDF haalt zelf geen
// externe plaatjes op (de html2canvas-route kan dat wél, zij het als raster).
// URL-schemabeveiliging: een relatieve URL (geen schema, bijv. "stroom.png"
// of "/img/plaatje.png" vanaf het eigen intranet) is altijd oké. Staat er
// wél een schema, dan alleen http, https of data:image — een verrassing als
// "javascript:...", "blob:" of "ftp:" is vrijwel altijd een plakfout en zou
// anders een kapot of onverwacht beeld in preview, print en export slepen.
function stroomUrlToegestaan(url) {
  const m = url.match(/^([A-Za-z][A-Za-z0-9+.-]*:)/);
  if (!m) return true; // relatief: geen schema om op stuk te lopen
  const s = m[1].toLowerCase();
  return s === "http:" || s === "https:" || url.toLowerCase().startsWith("data:image/");
}

// Het URL-deel van het veld: een kaal URL'tje zoals het staat, een volledig
// ![bijschrift](url)-blok zonder haakjes. De ene plek waar de veldvorm
// wordt opengeslagen, zodat beeldregel en weigeringsmelding nooit over
// welk URL'er ze oordelen uit elkaar kunnen lopen.
function stroomUrlUitVeld() {
  const rauw = stroomInput.value.trim();
  if (!rauw) return "";
  if (/^!\[[^\]]*\]\([^)]*\)$/.test(rauw)) return rauw.slice(rauw.indexOf("(") + 1, -1);
  return rauw;
}

function stroomRegelTekst() {
  const rauw = stroomInput.value.trim();
  if (!rauw) return "";
  if (/^!\[[^\]]*\]\([^)]*\)$/.test(rauw)) {
    // complete notatie: het schema van de ópgenomen URL geldt,
    // een afgewezen schema laat de hele regel vallen
    return stroomUrlToegestaan(stroomUrlUitVeld()) ? rauw : "";
  }
  return stroomUrlToegestaan(rauw) ? `![Stroomschema](${rauw})` : "";
}

// Zichtbare weigering: een geweigerd URL-schema liet
// de beeldregel woordloos vallen, waarna "waar is mijn plaatje?" de enige
// feedback was. Deze helper is de boodschap: wél invoer, maar géén
// beeldregel opgeleverd, dan is er geweigerd en noemt de melding het schema
// en de URL erbij. Leeg veld of toegestaan schema: null, niets te melden.
function stroomWaarschuwing() {
  const url = stroomUrlUitVeld();
  if (!url || stroomUrlToegestaan(url)) return null;
  const schema = url.match(/^([A-Za-z][A-Za-z0-9+.-]*:)/)[1];
  return T("stroom.geweigerd", { schema, url });
}

// De weigering is een toestand, geen eenmalige gebeurtenis: zolang het veld
// het geweigerde schema houdt, komt de melding bij élke herbouw terug. Op
// het moment dat het veld is hersteld, klinkt één keer een korte
// bevestiging — daarna blijft de statusbalk met rust, anders zou élke
// toetsaanslag in welk veld dan ook er iets op gaat zetten.
let stroomMeldingActief = false;
function toonStroomStatus() {
  const boodschap = stroomWaarschuwing();
  if (boodschap) {
    stroomMeldingActief = true;
    setStatus(boodschap, true);
    return;
  }
  if (!stroomMeldingActief) return;
  stroomMeldingActief = false;
  if (stroomInput.value.trim()) statusT("stroom.hersteld");
}

// ---------- Markdown generation (advisory template, CERT-briefstijl) ----------

function buildMarkdown() {
  const first = advisories[0];
  const producten = [...new Set(advisories.flatMap(extractProducts))];
  // Eén productnaam per CVE. Titel en aankondigingszin noemen álle producten;
  // eerder stond er alleen het product van het eerste CVE, waardoor een
  // advisory over nginx + OpenSSL toch "in nginx" heette. productNaam (het
  // eerste product) blijft als fallback voor de patchregel en de *-dienst-
  // formulering in de impacttekst.
  const productNamen = [...new Set(advisories.map(firstProductName).filter(Boolean))];
  const productStandaard = B("prod.standaard");
  const productLijst = benoemProducten(productNamen) || producten[0] || productStandaard;
  const productNaam = productNamen[0] || producten[0] || productStandaard;
  const aantal = advisories.length;
  const enkel = aantal === 1;
  const kwets = B(enkel ? "kwets.enkel" : "kwets.meer");

  const sev = { severity: maxSeverity(advisories) }; // zwaarste over alle CVE's
  const prioriteit = prioriteitSelect.value !== "auto"
    ? prioriteitSelect.value
    : mapSeverity(sev.severity).prioriteit;
  const kritiek = prioriteit === "Kritiek";

  // Titel: "Kritieke kwetsbaarheden in nginx" / "Belangrijke kwetsbaarheid in OpenSSH"
  const titel = titleInput.value.trim() ||
    B(kritiek ? "titel.kritiek" : "titel.belangrijk", { kwets, product: productLijst });

  const pubDate = dateInput.value.trim() || nowNl();
  const ref = refInput.value.trim();
  const versie = versieInput.value.trim() || "1.0";
  const aanhef = aanhefInput.value.trim();
  const opening = openingInput.value.trim();
  const bijnaam = bijnaamInput.value.trim();
  const partij = aankondigerInput.value.trim() || firstVendor(first) || B("partij.standaard");
  const aankondigingDatum = aankondigingDatumInput.value.trim() || briefDatum(pubDate) || B("datum.onlangs");
  const meldpunt = meldpuntInput.value.trim() || B("meldpunt.standaard");
  const geadresseerden = geadresseerdenInput.value.trim();
  const stroomRegel = stroomRegelTekst(); // optioneel beeld onder de adviezen

  // --- Aankondigingsparagraaf ---
  const hebben = /\sen\s|,\s/.test(partij) ? "hebben" : "heeft";
  // (tekst volgt de brief taal; de grammaticale stukjes hebben/zit/
  // ledigNl bestaan alleen in de Nederlandse woordeboektak, de Engelse
  // tekst gebruikt de stukken die hij nodig heeft: ledigEn is "a " bij
  // één kwetsbaarheid en "" bij meer)
  let aankondiging = B("lett.ankondiging", {
    datum: aankondigingDatum, hebben, partij,
    ledigNl: enkel ? "een " : "", ledigEn: enkel ? "a " : "",
    ernstigNl: kritiek ? "kritieke" : "belangrijke",
    ernstigEn: kritiek ? "critical" : "major",
    kwets, zit: enkel ? "zit" : "zitten", product: productLijst,
  });
  if (bijnaam) aankondiging += B("lett.bijnaam", { kwets, wordt: enkel ? "wordt" : "worden", bijnaam });

  // --- Impact ---
  // Standaard-impact wordt uit de zwaarste CVSS-vector afgeleid (AV/PR/UI);
  // een eigen ingevulde tekst heeft altijd voorrang.
  const impactBlock = impactInput.value.trim() || impactFromCvss(advisories, productNaam);

  // --- Handelingsperspectieven & Adviezen ---
  // Drie categorieën uit elkaar houden: wél een patchversie gevonden, géén
  // patchversie in de gegevens, en CVE's waarvan de gegevens zelf niet
  // opgehaald konden worden (die laatste is geen oordeel over een patch).
  const patchItems = advisories
    .filter((c) => !c._fetchFailed)
    .map((c) => patchLine(c, productNaam))
    .filter(Boolean);
  const mislukt = advisories.filter((c) => !c._fetchFailed && !fixedVersion(c)).map((c) => c.id);
  if (mislukt.length) {
    patchItems.push(B("adv.mislukt", { id: mislukt.join(", ") }));
  }
  const geblokt = advisories.filter((c) => c._fetchFailed).map((c) => c.id);
  if (geblokt.length) {
    patchItems.push(B("adv.geblokt", { id: geblokt.join(", ") }));
  }

  const eigen = handelInput.value
    .split(/\n+/)
    .map((s) => s.replace(/^[-*]\s*/, "").trim())
    .filter(Boolean);
  const adviezen = [
    ...patchItems,
    ...eigen,
    B("adv.aanwezig", { product: productLijst }),
    B("adv.nietpatchen"),
    B("adv.centraliseren", { meldpunt }),
  ].map((b) => `- ${b}`).join("\n");

  // --- Technische Details (per CVE: beschrijving, CWE, geraakte producten) ---
  const tech = advisories
    .map((c) => {
      const cwes = extractCwes(c);
      const lines = [];
      if (c._fetchFailed) {
        return `- **${c.id}:** ${B("tech.mislukt")}`;
      }
      if (cwes.length) lines.push(`${B("tech.type")} ${cwes.join(", ")}.`);
      const prod = extractProducts(c);
      if (prod.length) lines.push(`${B("tech.geraakt")} ${prod.join("; ")}.`);
      const kev = kevStatusText(c);
      if (kev) lines.push(kev);
      const epss = epssRegelTekst(c);
      if (epss) lines.push(epss);
      const status = cveStatus(c);
      if (status) lines.push(status.note);
      return `- **${c.id}:** ${bestDescription(c)}${lines.length ? "\n\n" + lines.map((l) => `  ${l}`).join("\n\n") : ""}`;
    })
    .join("\n\n");

  // --- CVSS-tabel: aparte kolommen (vakken) voor v4.0 en v3.1 per CVE ---
  const cvssTable = [
    "| CVE | CVSS v4.0 | CVSS v3.1 |",
    "| --- | --- | --- |",
    ...advisories.map((c) => {
      if (c._fetchFailed) return `| ${c.id} | *geen gegevens* | *geen gegevens* |`;
      const { v4, v31 } = cvssByFamily(c);
      return `| ${c.id} | ${cvssCell(v4)} | ${cvssCell(v31)} |`;
    }),
  ].join("\n");

  // Oudere CVE's hebben vaak alleen CVSS v3.0/v2.0; toon die score dan als
  // toelichting onder de tabel in plaats van tweemaal "Niet beschikbaar".
  const cvssNotes = advisories
    .map((c) => {
      const { v4, v31, v30, v20 } = cvssByFamily(c);
      if (v4 || v31) return null;
      const older = v30 || v20;
      if (!older) return null;
      let s = B("tech.cvsslet", { id: c.id, versie: older.version, score: older.score, ernst: briefErnst(older.severity) });
      if (older.vector) s += `, vector \`${older.vector}\``;
      return s + ".*";
    })
    .filter(Boolean);
  const cvssBlock = cvssTable + (cvssNotes.length ? "\n\n" + cvssNotes.join("\n") : "");

  // --- Referenties ---
  // Gegroepeerd per CVE bij meerdere CVE's (elke groep met eigen kopje),
  // plat als er maar één CVE referenties heeft. Kale URL's (geen <... >-
  // autolink): de voorbeeldadvisories gebruiken kale URL's, die in e-mail en
  // de meeste editors direct klikbaar zijn.
  const refGroups = groepeerReferenties(advisories);
  let refsBlock = B("tech.geenref");
  if (refGroups.length === 1) {
    refsBlock = refGroups[0].refs.map((r) => `- ${r.url}`).join("\n");
  } else if (refGroups.length > 1) {
    refsBlock = refGroups
      .map((g) => `**${g.id}:**\n${g.refs.map((r) => `- ${r.url}`).join("\n")}`)
      .join("\n\n");
  }

  // Distributeurtrackers ná de referenties: kale URL's (dezelfde conventie),
  // één regel per CVE. Bij uitsluitend mislukte CVE's vervalt het blok.
  const distrRegels = distributeurRegels(advisories);
  const distrBlock = distrRegels.length
    ? `\n${B("distr.kop")}\n\n${distrRegels.join("\n")}\n`
    : "";

  // De ingebouwde standaarddisclaimer volgt de brief taal (twee
  // varianten); een eigen disclaimer.md is één bestand in één taal en
  // wordt niet vertaald.
  const disclaimerBlock = (disclaimerText || (briefTaal() === "en" ? DEFAULT_DISCLAIMER_EN : DEFAULT_DISCLAIMER)).trim();

  return `${B("kop.versie")} ${versie}${ref ? ` \u2014 ${ref}` : ""}

${aanhef ? aanhef + "\n\n" : ""}${opening ? opening + "\n\n" : ""}# ${titel}

${aankondiging}

${B("kop.impact")}

${impactBlock}

${B("kop.adviezen")}

${adviezen}
${stroomRegel ? `\n${stroomRegel}\n` : ""}
${B("kop.tech")}

${tech}

${B("tech.cvsskop")}

${cvssBlock}

${B("tech.aanvullend")}

${refsBlock}
${distrBlock}
${B("brief.afsluiting")}
${geadresseerden ? `\n${B("brief.geadresseerden", { wie: geadresseerden })}\n` : ""}
${B("kop.disclaimer")}

${disclaimerBlock}
`;
}

// ---------- Tiny markdown renderer (preview) ----------

// URL-schema voor koppelingen in de preview: alleen http(s), mailto, een
// relatieve verwijzing of een anker. De advisorytekst is deels
// gebruikersinvoer (beschrijvingen zijn bewerkbaar, referenties komen uit NVD)
// en `[tekst](javascript:...)` zou anders als href in de preview belanden.
// Sinds de CSP in index.html blokkeert script-src zulke URI's al (geen
// 'unsafe-inline'), maar twee sloten op één deur is hier goedkoop: een
// geweigerde koppeling wordt kale tekst in plaats van een link.
function hrefToegestaan(url) {
  const s = String(url || "").trim();
  if (!s) return false;
  if (s.startsWith("#") || s.startsWith("/") || s.startsWith("./")) return true;
  const m = s.match(/^([A-Za-z][A-Za-z0-9+.-]*:)/);
  if (!m) return true; // geen schema: relatief
  const schema = m[1].toLowerCase();
  return schema === "http:" || schema === "https:" || schema === "mailto:";
}

function mdToHtml(md) {
  const esc = escHtml; // gedeelde helper: geen tweede escape-variant
  // Koppeling of (bij een geweigerd schema) alleen de linktekst.
  const koppel = (tekst, url) => (hrefToegestaan(url)
    ? `<a href="${url}" target="_blank" rel="noopener noreferrer">${tekst}</a>`
    : tekst);
  // Ook de underscorevorm (__vet__, _cursief_). Die wordt alleen herkend op
  // een woordgrens: een underscore midden in een woord is een naam
  // (snake_case, een bestandsnaam, een CVE-veld) en geen opmaak. CommonMark
  // schrijft die grens ook voor, en zonder haar zou "snake_case_naam"
  // halverwege schuin worden gezet.
  const inline = (s) => s
    .replace(/`([^`]+)`/g, "<code>$1</code>")
    .replace(/\*\*([^*]+)\*\*/g, "<strong>$1</strong>")
    .replace(/\*([^*]+)\*/g, "<em>$1</em>")
    .replace(/(^|[^\w])__([^_]+)__(?=[^\w]|$)/g, "$1<strong>$2</strong>")
    .replace(/(^|[^\w])_([^_]+)_(?=[^\w]|$)/g, "$1<em>$2</em>")
    // Afbeelding vóór de koppeling: ![alt](url) deelt de syntaxis met
    // [tekst](url). De HTML-escaping (esc draait vóór inline) garandeert
    // dat de src hier geen quotes bevat die uit het src-attribuut breken.
    // Afbeeldingen laden lazy (geen blokkerende fetch tijdens de
    // herbouw) en zenden geen referrer naar externe plaatjesservers. De
    // printdialoog en de raster-PDF werken op dezelfde HTML; beide laden de
    // plaatjes zelf (print-rendering en html2canvas' eigen imagelader), dus
    // de lazy-attributen kosten hun niets.
    .replace(/!\[([^\]]*)\]\(([^)]+)\)/g, '<img src="$2" alt="$1" loading="lazy" referrerpolicy="no-referrer">')
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, (mm, tekst, url) => koppel(tekst, url))
    .replace(/&lt;(https?:\/\/[^&\s>]+)&gt;/g, (mm, url) => koppel(url, url))
    // Autolink. De afsluitende punt, komma of sluitende haak van een zin hoort
    // bij de omtrek en niet bij de URL: "Zie https://x.nl/a." linkte de punt
    // mee in de href. De URL-groep is daarom lui (zo kort mogelijk) en een
    // lookahead dwingt af dat hij op een echte woordgrens stopt; de
    // punctuatiegroep valt daarna buiten de ankertag (groep $3).
    .replace(/(^|[\s(])(https?:\/\/[^\s<)"]+?)([.,;:!?)]*)(?=$|[\s(])/g,
      (mm, voor, url, leesteken) => `${voor}${koppel(url, url)}${leesteken}`)
    .replace(/&lt;br\s*\/?&gt;/g, "<br>");

  const lines = esc(md).split("\n");
  const out = [];
  let inTable = false, inList = false, inCode = false, para = [];

  const flushPara = () => { if (para.length) { out.push(`<p>${inline(para.join(" "))}</p>`); para = []; } };
  const closeList = () => { if (inList) { out.push("</ul>"); inList = false; } };
  const closeTable = () => { if (inTable) { out.push("</table>"); inTable = false; } };

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (/^```/.test(line)) { flushPara(); closeList(); closeTable();
      out.push(inCode ? "</code></pre>" : "<pre><code>"); inCode = !inCode; continue; }
    if (inCode) { out.push(line + "\n"); continue; }

    if (/^\|/.test(line)) {
      flushPara(); closeList();
      const cells = line.split("|").slice(1, -1).map((c) => c.trim());
      if (/^[\s:|-]+$/.test(line)) continue; // separator row
      if (!inTable) { out.push("<table>"); inTable = true;
        out.push("<tr>" + cells.map((c) => `<th>${inline(c)}</th>`).join("") + "</tr>");
      } else {
        out.push("<tr>" + cells.map((c) => `<td>${inline(c)}</td>`).join("") + "</tr>");
      }
      continue;
    }
    closeTable();

    if (/^- /.test(line.trim())) { flushPara();
      if (!inList) { out.push("<ul>"); inList = true; }
      out.push(`<li>${inline(line.trim().slice(2))}</li>`); continue; }
    closeList();

    // Alinea-grenzen: de alinea wordt alleen gesloten op blokovergangen (kop,
    // citation, hr) en op lege regels. Eerder stond de flushPara bovenaan deze
    // aftakking, waardoor élke losse regel zijn eigen <p> kreeg en twee
    // opeenvolgende tekstregels nooit samenvoegden zoals markdown voorschrijft.
    let m;
    if ((m = line.match(/^(#{1,4})\s+(.*)/))) { flushPara(); out.push(`<h${m[1].length}>${inline(m[2])}</h${m[1].length}>`); continue; }
    // Let op: de regels zijn allang escaped (esc() draait vóór de lus), dus een
    // citation-teken staat hier als &gt;. De oorspronkelijke test /^>/ was daardoor
    // nooit waar en blokkeerde het blockquote-subdeel (nu getest, sectie 16).
    if (/^&gt;\s?/.test(line)) {
      flushPara();
      // Opeenvolgende citaatregels horen in één blockquote, niet elk in een
      // eigen blok: een citaat van drie regels gaf drie losse blokken met
      // eigen marge en rand. Verzamel de aansluitende regels in één keer en
      // laat de lus eroverheen springen.
      const stukken = [];
      let j = i;
      while (j < lines.length && /^&gt;\s?/.test(lines[j])) {
        stukken.push(lines[j].replace(/^&gt;\s?/, ""));
        j++;
      }
      out.push(`<blockquote>${stukken.map(inline).join("<br>")}</blockquote>`);
      i = j - 1;
      continue;
    }
    if (/^---+$/.test(line.trim())) { flushPara(); out.push("<hr>"); continue; }
    if (line.trim()) para.push(line.trim()); else flushPara(); // lege regel: alinea-einde
  }
  flushPara(); closeList(); closeTable();
  if (inCode) out.push("</code></pre>");
  return out.join("\n");
}

// ---------- CVE cards UI ----------

// Debounce: na een veldwijziging de advisory direct (live) herbouwen zonder
// opnieuw op te halen — voor zover er al gegevens opgehaald zijn.
let refreshTimer = null;
function queueRefresh() {
  if (!advisories.length) return; // nog niets gegenereerd: niets te herbouwen
  clearTimeout(refreshTimer);
  refreshTimer = setTimeout(refreshOutput, 150);
}

// Bouw de advisory opnieuw uit de huidige gegevens (bijv. na een bewerkte
// beschrijving op een kaart), zonder opnieuw te fetchen. Handmatig bewerkte
// raw-tekst heeft voorrang: die wordt niet overschreven door veldwijzigingen
// (dat kan expliciet via "Opnieuw genereren uit velden").
function refreshOutput() {
  if (!advisories.length) return;
  if (!manualEdits) {
    lastMarkdown = buildMarkdown();
    previewEl.innerHTML = mdToHtml(lastMarkdown);
    rawEl.value = lastMarkdown;
  }
  toonStroomStatus(); // geweigerd stroomschema-schema meldt zich direct
  saveState();
}

// ---------- Bewerkbare raw-markdown ----------
// De raw-tab is een textarea: een enkele zinsdraai corrigeren kan nu in de
// app zelf. Na handmatig editten bouwen veldwijzigingen de tekst niet meer
// over; de knop "Opnieuw genereren uit velden" herstelt de automatische tekst.
rawEl.addEventListener("input", () => {
  if (!advisories.length) return;
  manualEdits = true;
  lastMarkdown = rawEl.value;
  previewEl.innerHTML = mdToHtml(lastMarkdown);
  if (regenBtn) regenBtn.disabled = false;
  saveState();
});

if (regenBtn) {
  regenBtn.addEventListener("click", () => {
    manualEdits = false;
    refreshOutput();
    if (advisories.length) statusT("status.opnieuw");
  });
}

// ---------- Geschiedenis van gegenereerde advisory's ----------
// De laatste N resultaten (max HISTORY_MAX) blijven in LocalStorage bewaren
// en zijn via de dropdown terug te zetten: tekst, onderliggende CVE-gegevens,
// de ingevulde CVE-lijst én de briefvelden van dat moment (titel, nummer,
// datum, prioriteit, tekstvelden). Items van vóór de veldsnapshots herstellen
// alleen de tekst; één item of de hele lijst wissen kan via de knoppen naast
// de dropdown, en elke regel kan een eigen naam krijgen via het labelveld
// ("Testomgeving maart" in plaats van alleen een tijdstempel).

const HISTORY_KEY = "advisory-writer:history-v1";
const HISTORY_MAX = 8;

// Snapshot van de briefvelden: de content van de brief, zonder
// browservoorkeuren (API-sleutel, "Vers ophalen", "PDF via printdialoog" en
// de beschrijvingstaal — die laatste is een weergavekeuze die bij herstel
// juist NIET mee mag met een oud moment, temeer omdat de kaarten bij herstel
// vóór applyFields worden getekend) en zonder het CVE-veld (dat apart als
// cves-lijst meegaat).
const HISTORY_FIELD_IDS = MEMORIZED_FIELDS.filter(
  (id) => id !== "nvd-apikey" && id !== "no-cache" && id !== "pdf-print"
    && id !== "taal-select" && id !== "ui-taal" && id !== "cve-input"
);

function captureFields() {
  const velden = {};
  for (const id of HISTORY_FIELD_IDS) {
    const el = document.getElementById(id);
    if (!el) continue;
    const v = el.type === "checkbox" ? el.checked : el.value;
    if (v !== "" && v != null) velden[id] = v; // lege velden hoeven niet mee
  }
  return velden;
}

function applyFields(velden) {
  if (!velden) return; // oud item zonder snapshot: alleen de tekst herstellen
  for (const [id, v] of Object.entries(velden)) {
    const el = document.getElementById(id);
    if (!el) continue;
    if (el.type === "checkbox") el.checked = !!v;
    else el.value = v;
    saveField(el); // ook in het veldgeheugen: herstel overleeft een herladen
  }
}

function historyRead() {
  try { return JSON.parse(localStorage.getItem(HISTORY_KEY)) || []; }
  catch { return []; }
}

function historyPush() {
  if (!advisories.length || !lastMarkdown) return;
  const list = historyRead();
  // Dedup over de HELE lijst, niet alleen de bovenste regel: een ouder item
  // herstellen en opnieuw opslaan gaf eerst een duplicaat bovenaan. Het
  // gevonden item wordt verplaatst in plaats van verdubbeld, zodat de lijst
  // één regel per unieke tekst houdt en de volgorde de laatste bewerking
  // volgt.
  const bestaand = list.findIndex((e) => e.markdown === lastMarkdown);
  if (bestaand === 0) return; // staat al bovenaan: niets te doen
  if (bestaand > 0) list.splice(bestaand, 1);
  const ids = advisories.map((c) => c.id).filter(Boolean);
  const ts = new Date().toISOString();
  // Unieke sleutel: twee pushes binnen dezelfde milliseconde (twee snelle
  // klikken, of een test die synchroon pusht) leverden dezelfde key op.
  // historyRestore vond dan de eerste treffer in plaats van de bedoelde
  // regel, en historyDelete wiste beide regels in één keer. De tijdstempel
  // blijft de basis; alleen bij een botsing komt er een volgnummer achter.
  let key = ts;
  for (let n = 2; list.some((e) => e.key === key); n++) key = `${ts}#${n}`;
  const label = new Intl.DateTimeFormat(uiTaal() === "en" ? "en-GB" : "nl-NL", {
    day: "2-digit", month: "short", hour: "2-digit", minute: "2-digit", timeZone: "Europe/Amsterdam",
  }).format(new Date(ts));
  list.unshift({
    key,
    label,
    ref: refInput.value.trim() || "",
    cves: ids,
    markdown: lastMarkdown,
    manual: manualEdits,
    fields: captureFields(), // veldwaarden van dit moment, voor trouw herstel
    advisories: advisories.map(compactAdvisory), // compact: alleen wat herstel nodig heeft
  });
  try {
    localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, HISTORY_MAX), jsonZonderCacheVlag));
  } catch {
    // quota: probeer met minder regels (compacte records zijn al veel kleiner
    // dan de volledige NVD-objecten, maar acht regels met grote CVSS-metrics
    // en configurations kunnen de 5 MB alsnog raken)
    try { localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 3), jsonZonderCacheVlag)); } catch { /* opgegeven */ }
  }
  renderHistory();
}

// Tekst van één dropdownregel: eigen naam (optioneel) vóór de tijdstempel;
// de tijdstempel blijft altijd zichtbaar, want die bepaalt de volgorde en het
// tijdstip. Naamloze en oude regels (zonder naamveld) tonen dus exact hetzelfde
// als voorheen. Aparte functie, zodat de notatie los testbaar is (de DOM-stub
// bewaart geen kindopties, dus via renderHistory is de tekst niet te zien).
function geschiedenisOptieTekst(e) {
  const wat = e.ref || (e.cves && e.cves[0]) || "advisory";
  return `${e.naam ? `${e.naam} \u00b7 ` : ""}${e.label} \u2014 ${wat}${e.manual ? ` ${T("hist.handmatig")}` : ""}`;
}

function renderHistory() {
  const list = historyRead();
  const prev = historySelect.value; // gemaakte keuze behouden na push/wissen
  historySelect.innerHTML = "";
  const ph = document.createElement("option");
  ph.value = "";
  ph.textContent = list.length ? "—" : T("hist.leeg");
  historySelect.appendChild(ph);
  for (const e of list) {
    const o = document.createElement("option");
    o.value = e.key;
    o.textContent = geschiedenisOptieTekst(e);
    historySelect.appendChild(o);
  }
  historySelect.value = list.some((e) => e.key === prev) ? prev : "";
  historySelect.disabled = !list.length;
  if (histDelBtn) histDelBtn.disabled = !historySelect.value;
  if (histClearBtn) histClearBtn.disabled = !list.length;
  // De vergelijkingsknop heeft een geschiedenisregel nodig, maar geen
  // selectie: zonder keuze pakt renderDiff de nieuwste regel die afwijkt.
  if (diffBtn) diffBtn.disabled = !list.length;
  // Het labelveld toont de naam van de geselecteerde regel (bewaarbaar met
  // Enter of blur); zonder selectie staat het leeg — een ingetypte naam bij
  // geen geselecteerde regel is een halve toestand die je beter niet laat
  // staan, en de change-handler meldt dat.
  if (histLabelInput) {
    const geselecteerd = list.find((e) => e.key === historySelect.value);
    histLabelInput.value = geselecteerd && geselecteerd.naam ? geselecteerd.naam : "";
    histLabelInput.disabled = !list.length;
  }
}

function historyRestore(key) {
  const e = historyRead().find((x) => x.key === key);
  if (!e) return;
  advisories = Array.isArray(e.advisories) ? e.advisories : [];
  lastMarkdown = e.markdown || "";
  manualEdits = !!e.manual;
  if (advisories.length) {
    renderCveCards();
    dataPanel.classList.remove("hidden");
  } else {
    // Item zónder CVE-gegevens (oud of handmatig leeg item): voorheen bleven
    // de kaarten van de vorige advisory op scherm staan, alsof ze bij de
    // herstelde tekst hoorden. Nu worden ze gewist en gaat het paneel weg.
    cveCards.innerHTML = "";
    dataPanel.classList.add("hidden");
  }
  previewEl.innerHTML = mdToHtml(lastMarkdown);
  rawEl.value = lastMarkdown;
  if (regenBtn) regenBtn.disabled = !manualEdits;
  outputPanel.classList.remove("hidden");
  copyBtn.disabled = downloadBtn.disabled = pdfBtn.disabled = false;
  if (pdfOpmaakBtn) pdfOpmaakBtn.disabled = false;
  if (jsonBtn) jsonBtn.disabled = false;
  if (docxBtn) docxBtn.disabled = false;
  if (e.cves && e.cves.length) {
    cveInput.value = e.cves.join("\n");
    saveField(cveInput);
  }
  applyFields(e.fields); // ook titel, nummer, datum, prioriteit en tekstvelden
  if (historySelect.value !== e.key) historySelect.value = e.key;
  // Dropdown en labelveld synchroniseren: de select staat nu op dit item,
  // dus het labelveld moet diens naam tonen (renderHistory behoudt de keuze).
  renderHistory();
  statusT("hist.hersteld", { wie: e.naam ? `${e.naam}, ` : "", label: e.label });
}

// Eigen naam voor een geschiedenisregel: de tijdstempel blijft, de naam gaat
// ervoor staan (dropdown én herstelmelding). Lege invoer maakt de regel weer
// naamloos; spaties worden gecolapst en de naam afgekapt op 60 tekens (de
// maxlength van het veld, de kap is ook voor oude/ingetikte plaktekst). De
// naam is een extra veld in de bestaande JSON: oude items zonder naam en
// items die al vóór deze functie zijn opgeslagen, gedragen zich onveranderd.
function historyRename(key, naam) {
  const list = historyRead();
  const e = list.find((x) => x.key === key);
  if (!e) return null; // intussen gewist: niets te doen
  const schone = String(naam || "").replace(/\s+/g, " ").trim().slice(0, 60);
  if (schone) e.naam = schone;
  else delete e.naam; // lege invoer = terug naar alleen de tijdstempel
  // Zelfde opslagvorm als historyPush en saveState: de _cached-vlag hoort
  // niet in de browseropslag (hij zegt alleen iets tijdens de lopende
  // generatiebeurt), en zonder deze replacer sloop hij er via een hernoeming
  // alsnog in.
  try { localStorage.setItem(HISTORY_KEY, JSON.stringify(list, jsonZonderCacheVlag)); }
  catch { try { localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 3), jsonZonderCacheVlag)); } catch { /* opgegeven */ } }
  renderHistory();
  return schone; // "" betekent: naamloos gemaakt
}

// Eén item wissen ("Wis item") of de hele lijst legen ("Wis alles").
function historyDelete(key) {
  const list = historyRead().filter((e) => e.key !== key);
  // Zelfde opslagvorm als historyPush en saveState; zie historyRename.
  try { localStorage.setItem(HISTORY_KEY, JSON.stringify(list, jsonZonderCacheVlag)); }
  catch { try { localStorage.setItem(HISTORY_KEY, JSON.stringify(list.slice(0, 3), jsonZonderCacheVlag)); } catch { /* opgegeven */ } }
  renderHistory();
}

function historyClearAll() {
  try { localStorage.removeItem(HISTORY_KEY); } catch { /* al leeg */ }
  renderHistory();
}

// ---------- Verschil met een eerdere versie (herissue) ----------
// De geschiedenis bewaart per regel de volledige markdown, dus een diff is
// een vergelijking van twee strings. LCS op regelniveau: dat geeft een
// uitgelijnd resultaat (een gewijzigde regel komt als weg+bij naast elkaar
// te staan in plaats van als losse blokken), en bij een advisory van
// honderden regels is de tabel klein genoeg om synchroon te bouwen. Boven de
// 600 regels per kant valt de functie terug op een regelvergelijking zonder
// uitlijning: het resultaat blijft bruikbaar, alleen niet meer uitgelijnd.
const DIFF_MAX_REGELS = 600;

function regelDiff(oudTekst, nieuwTekst) {
  const a = String(oudTekst || "").split("\n");
  const b = String(nieuwTekst || "").split("\n");
  const uit = [];
  if (a.length > DIFF_MAX_REGELS || b.length > DIFF_MAX_REGELS) {
    const oud = new Map();
    for (const r of a) oud.set(r, (oud.get(r) || 0) + 1);
    for (const r of b) {
      if (oud.get(r)) { oud.set(r, oud.get(r) - 1); uit.push({ type: "gelijk", tekst: r }); }
      else uit.push({ type: "bij", tekst: r });
    }
    for (const r of a) if (oud.get(r)) { oud.set(r, oud.get(r) - 1); uit.push({ type: "weg", tekst: r }); }
    return uit;
  }
  const n = a.length;
  const m = b.length;
  const t = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      t[i][j] = a[i] === b[j] ? t[i + 1][j + 1] + 1 : Math.max(t[i + 1][j], t[i][j + 1]);
    }
  }
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (a[i] === b[j]) { uit.push({ type: "gelijk", tekst: a[i] }); i++; j++; }
    else if (t[i + 1][j] >= t[i][j + 1]) { uit.push({ type: "weg", tekst: a[i] }); i++; }
    else { uit.push({ type: "bij", tekst: b[j] }); j++; }
  }
  while (i < n) uit.push({ type: "weg", tekst: a[i++] });
  while (j < m) uit.push({ type: "bij", tekst: b[j++] });
  return uit;
}

// Welke regel is het vergelijkingspunt? De geselecteerde geschiedenisregel,
// of anders de nieuwste regel die van de tekst op het scherm afwijkt. Zo
// werkt de knop ook zonder eerst iets te selecteren, en pakt hij bij een
// verse generatie automatisch de vorige versie.
function diffDoel() {
  const list = historyRead();
  if (!list.length) return null;
  const gekozen = list.find((e) => e.key === historySelect.value);
  if (gekozen) return gekozen;
  return list.find((e) => e.markdown !== lastMarkdown) || list[0];
}

function renderDiff() {
  if (!diffPanel) return;
  const doel = diffDoel();
  if (!doel) {
    diffPanel.innerHTML = "";
    diffPanel.classList.add("hidden");
    statusT("diff.geen", null, true);
    return;
  }
  const regels = regelDiff(doel.markdown, lastMarkdown);
  const weg = regels.filter((r) => r.type === "weg").length;
  const bij = regels.filter((r) => r.type === "bij").length;
  if (!weg && !bij) {
    diffPanel.innerHTML = `<div class="diff-kop">${escHtml(T("diff.gelijk"))}</div>`;
    diffPanel.classList.remove("hidden");
    setStatus(T("diff.gelijk"));
    return;
  }
  // Context: twee gelijke regels rond elk verschil, langere reeksen gelijke
  // regels worden samengevat. Zonder die inkorting is een diff van twee
  // lange advisory's vooral een lange lijst onveranderde tekst.
  const CTX = 2;
  const delen = [];
  let vorig = -10;
  regels.forEach((r, idx) => {
    if (r.type === "gelijk") {
      const dichtbij = regels.slice(Math.max(0, idx - CTX), idx).some((x) => x.type !== "gelijk")
        || regels.slice(idx + 1, idx + 1 + CTX).some((x) => x.type !== "gelijk");
      if (!dichtbij) return;
      if (idx - vorig > 1) delen.push(`<div class="diff-gat">\u2026</div>`);
      vorig = idx;
      delen.push(`<div class="diff-regel"> ${escHtml(r.tekst)}</div>`);
      return;
    }
    if (idx - vorig > 1) delen.push(`<div class="diff-gat">\u2026</div>`);
    vorig = idx;
    const teken = r.type === "weg" ? "\u2212" : "+";
    delen.push(`<div class="diff-regel ${r.type}">${teken} ${escHtml(r.tekst)}</div>`);
  });
  const kop = T("diff.kop", { label: doel.naam || doel.label, weg, bij });
  diffPanel.innerHTML = `<div class="diff-kop">${escHtml(kop)}</div>${delen.join("")}`;
  diffPanel.classList.remove("hidden");
  setStatus(T("diff.klaar", { weg, bij }));
}

// ---------- Controle vóór verzenden ----------
// Legt de brief naast de gegevens: klopt de versie die in de brief staat met
// het versieveld, staat elk opgehaald nummer erin, en beweert de brief niets
// over misbruik of patches wat de bron niet zegt (of omgekeerd). De merkers
// staan in BRIEF_TEKSTEN, want de brief heeft een eigen taalkeuze: een
// Engelse interface met een Nederlandse brief moet Nederlandse fragmenten
// zoeken. De functie is puur (geen DOM-schrijfacties) zodat de tests hem
// los kunnen aanroepen.
//
// De merkers zijn een ondergrens, geen exacte zin. Wie de brief handmatig
// herschrijft houdt de strekking maar niet de formulering, en dan gaf deze
// controle een valse melding: "de brief zegt niet dat er actief misbruik is"
// terwijl er woordelijk iets stond als "wordt actief geëxploiteerd". Per
// claim staat daarom een kleine lijst alternatieven in beide talen, en één
// treffer is genoeg. De enkelvoudige merkers in BRIEF_TEKSTEN blijven
// bestaan (de documentatie en de tests verwijzen ernaar) en gelden als
// eerste alternatief.
const CONTROLE_ALTERNATIEVEN = {
  kevActief: ["actief misbruik", "actief misbruikt", "actief geëxploiteerd",
    "active exploitation", "actively exploited", "known exploited"],
  // De geruststellende variant wordt vóór de actieve getoetst en uit de tekst
  // gestript: "geen actief misbruik" bevat anders de actieve merker en dan
  // zou een brief die het misbruik juist ontkent als bevestiging gelden.
  kevGeen: ["geen actief misbruik", "niet actief misbruikt",
    "no active exploitation", "not known to be exploited"],
  patch: ["patch beschikbaar", "patch uitgebracht", "is gepatcht",
    "patch available", "patch released", "has been patched"],
  epss: ["epss"],
};

// Staat één van de fragmenten in de tekst? De uitsluitlijst wordt er eerst
// uitgehaald, zodat een ontkenning niet als bevestiging telt.
function bevatEenVan(md, lijst, uitsluit) {
  let laag = String(md || "").toLowerCase();
  for (const u of uitsluit || []) laag = laag.split(String(u).toLowerCase()).join(" ");
  return lijst.some((m) => laag.includes(String(m).toLowerCase()));
}

function controleerAdvisory() {
  const fouten = [];
  const waars = [];
  const md = lastMarkdown || "";
  const ref = refInput.value.trim();
  const versie = versieInput.value.trim() || "1.0";
  const mVersie = md.match(/(?:Versie|Version):\s*([^\s\u2014-]+)/);
  if (mVersie && mVersie[1] !== versie) {
    fouten.push(T("controle.versie", { brief: mVersie[1], veld: versie }));
  }
  if (ref && !md.includes(ref)) fouten.push(T("controle.ref", { ref }));
  // CVE-dekking: wat is opgehaald tegenover wat er in de tekst staat. De
  // nummers uit de distributeurtrackers en de referenties tellen mee: die
  // staan in dezelfde tekst, dus een nummer dat daar wel en in de kop niet
  // voorkomt is nog steeds gedekt.
  const opgehaald = advisories.filter((c) => c && c.id).map((c) => c.id);
  // Ruimer dan parseCveList: die eist vier cijfergroepen, en juist een half
  // of verhaspeld nummer in de brief wil je hier zien. Een nummer dat de
  // parser afkeurt, is voor deze controle een nummer dat niet is opgehaald.
  const inBrief = new Set((md.match(/CVE-\d{4}-\d+/gi) || []).map((s) => s.toUpperCase()));
  const ontbreekt = opgehaald.filter((id) => !inBrief.has(id));
  const extra = [...inBrief].filter((id) => !opgehaald.includes(id));
  if (ontbreekt.length) fouten.push(T("controle.cve-ontbreekt", { lijst: ontbreekt.join(", ") }));
  if (extra.length) waars.push(T("controle.cve-extra", { lijst: extra.join(", ") }));
  // Misbruikclaim: per CVE met actief misbruik moet de brief dat zeggen. De
  // geruststellende variant wordt eerst getoetst en uit de tekst gestript,
  // zodat een ontkenning nooit als bevestiging geldt.
  const merkerActief = B("controle.merker-kev-actief");
  const merkerGeen = B("controle.merker-kev-geen");
  const heeftGeen = md.includes(merkerGeen) || bevatEenVan(md, CONTROLE_ALTERNATIEVEN.kevGeen);
  const heeftActief = md.includes(merkerActief)
    || bevatEenVan(md, CONTROLE_ALTERNATIEVEN.kevActief, CONTROLE_ALTERNATIEVEN.kevGeen);
  const actief = advisories.filter((c) => !c._fetchFailed && kevInfo(c)?.actief).map((c) => c.id);
  if (actief.length && !heeftActief) {
    fouten.push(T("controle.kev-actief", { lijst: actief.join(", ") }));
  }
  const heeftKevInfo = advisories.some((c) => !c._fetchFailed && kevInfo(c) !== null);
  if (heeftKevInfo && !heeftActief && !heeftGeen) {
    waars.push(T("controle.kev-geen"));
  }
  // Patchregel: een bekende patchversie hoort in de brief te staan.
  const metPatch = advisories.filter((c) => !c._fetchFailed && fixedVersion(c)).map((c) => c.id);
  if (metPatch.length && !bevatEenVan(md, CONTROLE_ALTERNATIEVEN.patch)) {
    fouten.push(T("controle.patch", { lijst: metPatch.join(", ") }));
  }
  // EPSS: een beschikbare score hoort in de brief te staan.
  const metEpss = advisories.filter((c) => !c._fetchFailed && epssInfo(c)).map((c) => c.id);
  if (metEpss.length && !bevatEenVan(md, CONTROLE_ALTERNATIEVEN.epss)) {
    waars.push(T("controle.epss"));
  }
  if (!impactInput.value.trim()) waars.push(T("controle.impact"));
  if (!handelInput.value.trim()) waars.push(T("controle.handel"));
  const stroom = stroomWaarschuwing();
  if (stroom) waars.push(T("controle.stroom", { melding: stroom }));
  return { fouten, waars };
}

function renderControle() {
  if (!controlePanel) return;
  const { fouten, waars } = controleerAdvisory();
  const regels = [];
  for (const f of fouten) regels.push(`<div class="controle-regel fout"><b>${escHtml(T("controle.fout"))}</b> ${escHtml(f)}</div>`);
  for (const w of waars) regels.push(`<div class="controle-regel waarschuwing"><b>${escHtml(T("controle.waarschuwing"))}</b> ${escHtml(w)}</div>`);
  if (!regels.length) regels.push(`<div class="controle-regel ok">${escHtml(T("controle.ok"))}</div>`);
  const kop = T("controle.kop", { fout: fouten.length, waars: waars.length });
  controlePanel.innerHTML = `<div class="diff-kop">${escHtml(kop)}</div>${regels.join("")}`;
  controlePanel.classList.remove("hidden");
  if (fouten.length) statusT("controle.klaar-fout", { fout: fouten.length, waars: waars.length }, true);
  else statusT("controle.klaar", { waars: waars.length });
}

// ---------- KEV/EPSS verversen zonder opnieuw op te halen ----------
// KEV-status en EPSS-scores veranderen dagelijks, de CVE-gegevens zelf
// nauwelijks. Deze knop haalt daarom alleen de twee verrijkingen opnieuw op:
// de KEV-feed en de EPSS-cache worden geleegd (anders zou de sessiecache de
// oude waarden teruggeven), de CVE's zelf blijven staan. Daarna worden de
// kaarten en de brief herbouwd, zodat een nieuwe KEV-opname direct in de
// tekst staat. Het aantal gewijzigde statussen wordt gemeld: dat is precies
// wat een herissue rechtvaardigt.
async function verversKevEpss() {
  if (!advisories.length) {
    statusT("ververs.geen", null, true);
    return;
  }
  statusT("ververs.bezig");
  const voor = new Map(advisories.map((c) => [c.id, JSON.stringify(kevInfo(c) || null)]));
  clearKevCache();
  clearEpssCache();
  const open = advisories.filter((c) => !c._fetchFailed);
  await Promise.all([loadKev(), laadEpss(open.map((c) => c.id))]);
  renderCveCards();
  refreshOutput();
  const veranderd = advisories.filter((c) => voor.get(c.id) !== JSON.stringify(kevInfo(c) || null)).length;
  statusT("ververs.klaar", { n: open.length, veranderd });
}

// ---------- Staatsherstel: laatste resultaat bewaren voor na herladen ----------

const STATE_KEY = "advisory-writer:state-v1";

// Laatst weggeschreven staat. refreshOutput draait na elke veldwijziging en
// schreef ook weg als er niets veranderd was (een debounce die afgaat zonder
// dat de tekst anders is). De vergelijking kost één string-vergelijking en
// bespaart een synchrone LocalStorage-schrijfactie van de volledige staat.
let laatsteStateJson = null;
function saveState() {
  try {
    const json = JSON.stringify(
      { advisories: advisories.map(compactAdvisory), markdown: lastMarkdown, manual: manualEdits },
      jsonZonderCacheVlag);
    if (json === laatsteStateJson) return;
    localStorage.setItem(STATE_KEY, json);
    laatsteStateJson = json;
  } catch { /* te groot of geblokkeerd: niet opslaan */ }
}

function restoreState() {
  let s = null;
  try { s = JSON.parse(localStorage.getItem(STATE_KEY)); } catch { s = null; }
  if (!s || !Array.isArray(s.advisories) || !s.advisories.length) return false;
  advisories = s.advisories;
  lastMarkdown = s.markdown || "";
  manualEdits = !!s.manual;
  renderCveCards();
  dataPanel.classList.remove("hidden");
  previewEl.innerHTML = mdToHtml(lastMarkdown);
  rawEl.value = lastMarkdown;
  if (regenBtn) regenBtn.disabled = !manualEdits;
  outputPanel.classList.remove("hidden");
  copyBtn.disabled = downloadBtn.disabled = pdfBtn.disabled = false;
  if (pdfOpmaakBtn) pdfOpmaakBtn.disabled = false;
  if (jsonBtn) jsonBtn.disabled = false;
  if (docxBtn) docxBtn.disabled = false;
  statusT("state.hersteld");
  // KEV en EPSS op de achtergrond bijladen als die gegevens ontbreken
  // (dezelfde route als in generate()). Twee losse .then-callbacks bouwden
  // de advisory hier twee keer na elkaar herbouwen; gebundeld in één
  // Promise.all is het nog één herbouw. De verzoeken dragen een eigen
  // AbortController: zodra de gebruiker zelf genereert, zijn ze achterhaald
  // (die beurt haalt KEV/EPSS zélf op) en wordt de download — bij de KEV-
  // feed al snel meerdere MB — afgebroken in plaats van ná afloop over het
  // nieuwe resultaat heen te renderen. Bij handmatig bewerkte tekst blijven
  // de kaarten met badge ververst, maar wordt de tekst niet herschreven
  // (refreshOutput doet dat zelf).
  const openKev = advisories.some((c) => !c._fetchFailed && kevInfo(c) === null);
  const openEpss = advisories.filter((c) => !c._fetchFailed && !epssInfo(c)).map((c) => c.id);
  if (openKev || openEpss.length) {
    const controller = typeof AbortController !== "undefined" ? new AbortController() : null;
    achtergrondRun = controller;
    const signaal = controller ? controller.signal : undefined;
    const nogGeldig = () => !controller || !controller.signal.aborted;
    const laden = [];
    if (openKev) laden.push(loadKev(signaal));
    if (openEpss.length) laden.push(laadEpss(openEpss, signaal));
    Promise.all(laden).then(() => {
      if (nogGeldig()) { renderCveCards(); refreshOutput(); }
    });
  }
  return true;
}

function renderCveCards() {
  cveCards.innerHTML = "";
  for (const c of advisories) {
    if (c._fetchFailed) {
      const card = document.createElement("div");
      card.className = "cve-card";
      card.innerHTML = `
        <h3>${escHtml(c.id)} <span class="badge unknown">${T("kaart.geen-gegevens")}</span></h3>
        <div class="warn">${T("kaart.mislukt")}</div>`;
      cveCards.appendChild(card);
      continue;
    }
    const s = overallSeverity(c);
    const m = mapSeverity(s.severity);
    const cwes = extractCwes(c);
    const products = extractProducts(c);
    const { v4, v31, v30, v20 } = cvssByFamily(c);
    const older = !v4 && !v31 ? v30 || v20 : null; // oudere CVE: alleen v3.0/v2.0
    const cvssBox = (label, mm) => {
      if (!mm || mm.score == null) {
        return `<div class="cvss-box"><span class="label">${label}</span><div class="na">${T("kaart.niet-beschikbaar")}</div></div>`;
      }
      const mb = mapSeverity(mm.severity);
      return `<div class="cvss-box"><span class="label">${label}</span>` +
        `<div><span class="badge ${mb.badge}">${ernstLabel(mm.severity)} ${mm.score}</span>` +
        `${mm.type ? ` <span class="badge unknown">${mm.type}</span>` : ""}</div>` +
        `${mm.vector ? `<code class="vector">${mm.vector}</code>` : ""}</div>`;
    };
    const status = cveStatus(c);
    const info = kevInfo(c);
    const ssvc = parseSsvc(c);
    let kevBadge = `<span class="badge unknown">${T("kaart.kev-onbekend")}</span>`;
    if (info) {
      kevBadge = info.actief
        ? `<span class="badge critical">${T("kaart.kev-actief")}${info.sinds ? ` ${T("kaart.sinds")} ${kaartDatum(info.sinds) || info.sinds}` : ""}</span>`
        : info.poc
          ? `<span class="badge medium">${T("kaart.poc")}</span>`
          : `<span class="badge low">${T("kaart.kev-geen")}</span>`;
    }
    const ssvcBadge = ssvc
      ? ` <span class="badge unknown" title="SSVC (CISA): exploitatie / automatability / technische impact">SSVC: ${escHtml([ssvc.exploitatie, ssvc.automatable, ssvc.technicalImpact].map((x) => x || "?").join(" / "))}</span>`
      : "";
    // EPSS-badge: groen < 0,05, geel 0,05-0,5, oranje >= 0,5 (de FIRST-
    // schaal; een hoge score = grote kans op misbruik in 30 dagen).
    const epss = epssInfo(c);
    const epssBadge = epss
      ? ` <span class="badge ${epss.score >= 0.5 ? "high" : epss.score >= 0.05 ? "medium" : "low"}" title="EPSS (FIRST): geschatte kans op misbruik in de komende 30 dagen${epss.percentile != null ? `; percentiel ${String(epss.percentile).replace(".", ",")}` : ""}">EPSS ${String(epss.score).replace(".", ",")}</span>`
      : "";
    const card = document.createElement("div");
    card.className = "cve-card";
    card.innerHTML = `
      <h3>${escHtml(c.id)} <span class="badge ${m.badge}">${ernstLabel(s.severity)}${s.score != null ? " " + s.score : ""}</span>
        <span class="badge unknown">${escHtml(c._source || "NVD")}</span>${kevBadge}${ssvcBadge}${epssBadge}${status ? ` <span class="badge medium">${status.label}</span>` : ""}</h3>
      <textarea class="desc-edit" rows="3" spellcheck="false" aria-label="${escHtml(T("kaart.desc-label", { id: c.id }))}" title="${escHtml(T("kaart.desc-title"))}">${escHtml(bestDescription(c))}</textarea>
      <div class="cvss-boxes">${cvssBox("CVSS v4.0", v4)}${cvssBox("CVSS v3.1", v31)}${older ? cvssBox("CVSS " + older.version, older) : ""}</div>
      <div class="meta-grid">
        <div><b>${T("kaart.publicatie")}</b> ${c.published ? kaartDatum(c.published) || "?" : "?"}</div>
        <div><b>CWE:</b> ${cwes.join(", ") || "?"}</div>
      </div>
      <div class="meta-grid"><div><b>${T("kaart.producten")}</b> ${products.map(escHtml).join(", ") || T("kaart.geen-producten")}</div></div>
      ${status ? `<div class="warn">${status.note}</div>` : ""}
      ${c._source === "CVE Program API" ? `<div class="warn">${T("kaart.cveprog")}</div>` : ""}
    `;
    // Invoer in een beschrijving gaat via queueRefresh (150 ms debounce).
    // refreshOutput herbouwt de hele preview (mdToHtml over de volledige
    // tekst) én schrijft de staat weg; per toetsaanslag was dat een volledige
    // parse plus een synchrone JSON.stringify van alle CVE-records.
    card.querySelector(".desc-edit").addEventListener("input", (e) => {
      c._descEdit = e.target.value;
      queueRefresh();
    });
    cveCards.appendChild(card);
  }
}

// ---------- Main flow ----------

// Retry-knop na uitval: na een beurt met ten minste één zachte
// uitval (mislukte CVE-nummers, KEV- of EPSS-uitval, geweigerd stroomschema)
// verschijnt de knop onder de statusbalk. Hij draait een volledige nieuwe
// generatie: geslaagde nummers komen uit de CVE-cache van een uur, dus alleen
// de uitvallen gaan opnieuw het netwerk op - en een expliciete klik heft de
// KEV/EPSS-afkoelperiode op, want de gebruiker oordeelt zelf dat een storing
// voorbij is in plaats van vijf minuten te wachten. Bij een volledig
// geslaagde beurt verdwijnt de knop weer; hij weerspiegelt steeds de uitkomst
// van de LAATSTE generatiebeurt (herstel vanuit de geschiedenis laat hem
// daarom intact). De whereheid van de knop wordt bijgehouden in
// retryKnopVisible, zodat tests en eventuele toekomstige UI-logica de toestand
// kunnen opvragen zonder de DOM te lezen.
let retryKnopVisible = false;
function toonRetryKnop(toon) {
  retryKnopVisible = toon;
  if (!retryBtn) return;
  retryBtn.classList[toon ? "remove" : "add"]("hidden");
}

// Taalkeuze: bij een andere voorkeur moeten de kaarten mee — hun
// beschrijvingsteksten zijn bij het renderen met de vorige taal ingevuld.
// Opslaan en advisory-herbouw doet het veldgeheugen al (taal-select staat in
// MEMORIZED_FIELDS: change → saveField + queueRefresh); dit is alleen de
// kaartverversing erbij.
if (taalSelect) {
  taalSelect.addEventListener("change", () => {
    if (advisories.length) renderCveCards();
  });
}

// Interface-taal: statieveel, kaarten, geschiedenis en
// de statusregel gaan direct mee naar de nieuwe taal. Het veld onthouden
// doet het veldgeheugen al (ui-taal staat in MEMORIZED_FIELDS).
if (uiTaalSelect) {
  uiTaalSelect.addEventListener("change", () => {
    vertaalUi();
    if (advisories.length) renderCveCards();
    renderHistory();
    herhaalStatus();
  });
}

if (retryBtn) {
  retryBtn.addEventListener("click", () => {
    // Expliciet proberen = de gebruiker vindt de storing voorbij: de
    // afkoelperiodes van KEV en EPSS worden gereset, anders slaan
    // loadKev/laadEpss de poging binnen de vijf minuten over en is de
    // knop een lege belofte. Mislukte nummers staan per definitie niet in
    // de CVE-cache (alleen successen worden gecachet), dus die gaan hoe dan
    // ook opnieuw het netwerk op. De return maakt de handler afwachtbaar
    // (de tests sluiten erop aan).
    if (kevFailed) { kevFailed = false; kevFailedAt = 0; }
    if (epssFailed) { epssFailed = false; epssFailedAt = 0; }
    return generate();
  });
}

async function generate() {
  const ids = parseCveList(cveInput.value);
  const genegeerd = discardedCveTokens(cveInput.value);
  if (!ids.length) {
    // Bij een volledig ongeldige lijst is de herkenningshint extra nuttig:
    // bij typos als 2026-99999 staat meteen in de melding wat er niet werd
    // herkend, in plaats van alleen de standaardtekst.
    setStatus(T("gen.ongeldig") +
      (genegeerd.length ? T("gen.niet-herkend", { lijst: genegeerd.join(", ") }) : ""), true);
    return;
  }

  // Een nieuwe generatie maakt achtergrondverzoeken van een herstel
  // ongedaan: KEV/EPSS worden nu binnen deze beurt opgehaald, dus een
  // herbouw ná afloop van die verzoeken zou over het nieuwe resultaat heen
  // renderen. Afbreken scheelt bovendien de halve download van de KEV-feed.
  if (achtergrondRun) {
    try { achtergrondRun.abort(); } catch { /* al weg */ }
    achtergrondRun = null;
  }

  fetchBtn.disabled = true;
  copyBtn.disabled = true;
  downloadBtn.disabled = true;
  pdfBtn.disabled = true;
  if (pdfOpmaakBtn) pdfOpmaakBtn.disabled = true;
  if (jsonBtn) jsonBtn.disabled = true;
  if (docxBtn) docxBtn.disabled = true;
  try {
    await generateUitvoeren(ids, genegeerd);
  } catch (e) {
    // Onverwachte fout (netwerkfouten zijn dat niet: die worden per CVE
    // opgevangen en worden stubs). Zonder deze catch zou de rejection alleen
    // in de console verschijnen terwijl de statusbalk op "Ophalen..." staat.
    console.error("Advisory Writer: onverwachte fout tijdens genereren", e);
    statusT("gen.onverwacht", { reden: e.message }, true);
    toonRetryKnop(true); // ook een onverwachte fout mag met één klik opnieuw
  } finally {
    // Alle vijf knoppen die
    // generate() hierboven uitschakelt worden altijd weer bedienbaar — bij
    // succes, bij een onverwachte fout (bijv. een renderingbug) én bij de
    // vroegtijdige return bij een volledige ophaalmislukking. Daarvoor
    // herstelde deze finally alleen de genereerknop en de andere vier zich
    // pas in de geslaagde afloop van generateUitvoeren: na een onverwachte
    // fout of een volledige mislukking bleven kopiëren, downloaden en beide
    // PDF-knoppen op slot staan tot een geslaagde beurt.
    fetchBtn.disabled = false;
    copyBtn.disabled = false;
    downloadBtn.disabled = false;
    pdfBtn.disabled = false;
    if (pdfOpmaakBtn) pdfOpmaakBtn.disabled = false;
    if (jsonBtn) jsonBtn.disabled = false;
    if (docxBtn) docxBtn.disabled = false;
  }
}

// Het eigenlijke werk van generate(); onverwachte fouten worden opgevangen
// en de knoppen hersteld door de wrapper erboven.
async function generateUitvoeren(ids, genegeerd) {
  advisories = [];
  manualEdits = false; // verse generatie: de automatische tekst doet weer mee
  if (regenBtn) regenBtn.disabled = true;
  toonRetryKnop(false); // knop verdwijnt tijdens de beurt; de uitkomst bepaalt of hij terugkomt

  await loadDisclaimer(); // opnieuw proberen, zodat een nieuw geplaatst bestand direct werkt

  // Alleen CVE's die echt het netwerk op krijgen rate-limit-vertraging:
  // cachede hits worden direct teruggegeven en hoeven niet in de rij te
  // staan. De stapgrootte schaalt daarom mee met het aantal
  // netwerkophaalacties, niet met het totaal (zie nvdStapMs).
  const { net: netIdSet } = netIndexen(ids, !noCacheInput.checked);
  // Van set naar array: het chunkplafond en de chunkvertraging lopen de
  // nummers per index af.
  const netIds = [...netIdSet];
  // Chunks eerst, dan de stap: de NVD-limiet geldt per verzoek en één chunk
  // is één verzoek (zie nvdStapMs).
  const chunks = [];
  for (let i = 0; i < netIds.length; i += NVD_BATCH_MAX) chunks.push(netIds.slice(i, i + NVD_BATCH_MAX));
  const stap = nvdStapMs(chunks.length, !!apiKeyInput.value.trim());
  // Terugval na een mislukte bundelcall: de nummers van die chunk gaan één
  // voor één opnieuw het netwerk op. Zonder deze teller startten ze allemaal
  // tegelijk (tot twintig parallelle NVD-verzoeken), en zonder sleutel geeft
  // NVD daar 429 op — waarna de CVE Program-backstop ze stilzwijgend van
  // mindere gegevens voorzag en die uitkomst ook nog een uur gecachet werd.
  // De teller spreidt ze met dezelfde stap als de chunks.
  let terugvalTeller = 0;
  const wachtVoorTerugval = () => new Promise((r) => setTimeout(r, (terugvalTeller++) * stap));
  // Echte voortgang: één startmelding (met de cache-verdeling) en daarna een
  // update per VOLTOOIDE ophaalactie. De meldingen hiervoor stonden vóór de
  // eerste await in de map-callback: die draaiden allemaal synchroon op t=0,
  // zodat alleen het laatste nummer zichtbaar was in plaats van de voortgang.
  let voltooid = 0;
  const uitCacheVooraf = ids.length - netIds.length;
  statusT(ids.length === 1 ? "gen.start.1" : "gen.start.n", {
    aantal: ids.length, net: netIds.length,
    cache: uitCacheVooraf ? T("gen.cache-uit", { n: uitCacheVooraf }) : "",
  });
  // Gebundeld ophalen: de nummers die het netwerk opgaan, verdwijnen in
  // chunks van NVD_BATCH_MAX in één NVD-verzoek (parameter cveIds) in plaats
  // van één verzoek per nummer. Acht nummers kosten daarmee één verzoek in
  // plaats van acht: de beurt wordt korter en het 5-per-30s-venster gespaard.
  // Chunks worden onderling wél vertraagd (chunkindex × stap), zodat de
  // ratelimit-correctheid van nvdStapMs behouden blijft. Wat de bundelrespons
  // niet teruggeeft — bijvoorbeeld een pas gemeld nummer dat NVD nog niet
  // kent — en een compleet mislukte bundelcall, krijgt de oude route-per-CVE
  // inclusief de CVE-Program-backstop; cachede nummers doen niet mee.
  const chunkBelofte = chunks.map((chunk, k) => {
    const p = (async () => {
      if (k > 0) await new Promise((r) => setTimeout(r, k * stap));
      return { kaart: await fetchNvdBatch(chunk), mislukt: false };
    })().catch((e) => {
      // Een mislukte bundelcall valt terug op de route per
      // nummer, maar liet daarvoor geen spoor na — in het veld was het
      // onderscheid tussen "NVD kende dit nummer niet" en "de hele bundel
      // faalde" dan raden. Eén console.warn per chunk, met het app-prefix
      // uit de andere foutpaden en de reden erbij (de route-per-nummer
      // meldt zijn uitval zelf al via de statusbalk).
      console.warn(`Advisory Writer: gebundelde NVD-call mislukt (${e.message}); de nummers van deze chunk worden per stuk opgehaald`);
      return { kaart: new Map(), mislukt: true };
    });
    return p;
  });
  const chunkVanId = new Map();
  chunks.forEach((chunk, k) => { for (const id of chunk) chunkVanId.set(id, k); });
  const results = await Promise.allSettled(ids.map(async (id) => {
    try {
      const k = chunkVanId.get(id);
      if (k === undefined) return await fetchCve(id); // cache-hit: direct teruggeven
      const { kaart, mislukt } = await chunkBelofte[k];
      const cve = kaart.get(id);
      if (cve) {
        cve._source = "NVD";
        delete cve._cached;
        cveCacheSet(id, cve); // volgende beurt is ook per nummer cache-raak
        return cve;
      }
      // Alleen bij een mislukte bundel pacen: een nummer dat de bundel wél
      // beantwoordde maar niet kende (typo, pas gemeld) is één verzoek en
      // hoeft niet te wachten.
      if (mislukt) await wachtVoorTerugval();
      return await fetchCve(id); // ontbreekt in de bundel: route-per-nummer
    } finally {
      voltooid += 1;
      statusT("gen.voortgang", { id, i: voltooid, n: ids.length });
    }
  }));

  // Een mislukt CVE verdwijnt niet meer stilzwijgend uit de advisory: er komt
  // een stub ({ id, _fetchFailed }) in plaats, zodat het nummer in de tekst
  // terugkomt met de melding "gegevens niet opgehaald" — en níet als
  // "geen patch gevonden", wat een oordeel over de patch inhoudt.
  const failed = [];
  results.forEach((r, i) => {
    if (r.status === "fulfilled") advisories.push(r.value);
    else { advisories.push({ id: ids[i], _fetchFailed: true }); failed.push(ids[i]); }
  });

  if (advisories.every((c) => c._fetchFailed)) {
    advisories = [];
    setStatus(T("gen.mislukt", { lijst: failed.join(", ") }) +
      (genegeerd.length ? T("gen.niet-herkend", { lijst: genegeerd.join(", ") }) : ""), true);
    toonRetryKnop(true); // volledige mislukking: bij uitstek een-opnieuwwaardig
    return; // de finally in generate() maakt alle knoppen weer bedienbaar
  }

  // KEV-feed is terugval: alleen ophalen als de NVD-respons voor een CVE
  // geen misbruikinfo (cisaExploitAdd/SSVC) bevat. Pas ná het ophalen te
  // beoordelen, want dan zijn de CVE-gegevens pas bekend. Niet-opgehaalde
  // CVE's (stubs) slaan we over: daarvoor is de feed alsnog ophalen zonde.
  // EPSS (exploitkans): één gebundeld verzoek voor alle wél opgehaalde
  // CVE's; de 24-u-cache maakt een tweede beurt netwerkloos (zie de
  // EPSS-sectie). Niet-opgehaalde CVE's (stubs) slaan we over.
  // De twee loaders lopen parallel: ze zijn onafhankelijk
  // (andere API, andere cache, eigen uitvalafhandeling) en voorheen telde
  // de wachttijd van de trage KEV-feed (meerdere MB) bij die van EPSS op.
  // Nu is het einde van de fase het langzaamste van de twee verzoeken in
  // plaats van de som. Beide loaders slikken hun fouten zelf in (Promise.all
  // kan hier dus niet verwerpen), en renderen/bouwen gebeurt pas ná beide.
  const nodigKev = advisories.some((c) => !c._fetchFailed && kevInfo(c) === null);
  const epssOpen = advisories.filter((c) => !c._fetchFailed).map((c) => c.id);
  const achtergrond = [];
  if (nodigKev) achtergrond.push(loadKev());
  if (epssOpen.length) achtergrond.push(laadEpss(epssOpen));
  await Promise.all(achtergrond);

  renderCveCards();
  dataPanel.classList.remove("hidden");
  refreshOutput();
  outputPanel.classList.remove("hidden");

  // De knoppen worden hier niet meer hersteld: de finally van
  // generate() doet dat voor élke uitkomst, en vangt daarmee ook de
  // vroegtijdige return hieronder (volledige ophaalmislukking) op.
  historyPush(); // resultaat bewaren in de geschiedenis (dedup vooraf)

  const ok = advisories.filter((c) => !c._fetchFailed).length;
  const uitCache = advisories.filter((c) => c._cached).length;
  const cacheDeel = uitCache ? T("gen.cache-deel", { n: uitCache }) : "";
  const basis = failed.length
    ? T("gen.klaar-deel", { ok, cache: cacheDeel, mis: failed.length, lijst: failed.join(", ") })
    : T("gen.klaar", { ok, cache: cacheDeel });
  const epssDeel = epssFailed ? T("gen.epss-uit") : "";
  // De afsluitende melding is bij een generatiebeurt
  // het tekststuk dat leesbaar achterblijft - refreshOutput erboven toonde
  // de stroomschema-weigering al direct, maar wordt hier overschreven.
  const stroomDeel = stroomWaarschuwing();
  setStatus(`${basis}${epssDeel}` + (genegeerd.length
    ? T("gen.niet-herkend", { lijst: genegeerd.join(", ") })
    : "") + (stroomDeel ? ` ${stroomDeel}` : ""));
  // Retry-knop: alles wat in deze beurt is afgehaakt, is opnieuw
  // op te halen: mislukte nummers (niet gecachet), KEV/EPSS (klik heft de
  // cooldown op) en het stroomschema (veld repareren en opnieuw bouwen).
  toonRetryKnop(failed.length > 0 || kevFailed || epssFailed || !!stroomDeel);
}

// ---------- Events ----------

fetchBtn.addEventListener("click", generate);

copyBtn.addEventListener("click", async () => {
  // De Clipboard-API bestaat alleen in beveiligde context (https of
  // localhost): op http:// of in een oude browser is navigator.clipboard
  // undefined en gooit writeText ter plekke. Zonder deze guard gaf een klik
  // dan alleen een ongevangen rejection in de console zonder enige status-
  // feedback; de deellink-knop ving dat al af, nu doet de kopieerknop dat
  // ook. De tekst is in dat geval nog steeds bereikbaar via downloaden en
  // de PDF-routes.
  try {
    await navigator.clipboard.writeText(lastMarkdown);
    statusT("kopieer.gelukt");
    historyPush(); // handmatige correcties bij het kopiëren vastleggen
  } catch {
    statusT("kopieer.mislukt", null, true);
  }
});

// Deellink: kopieert een URL met de huidige CVE-lijst (?cve=...); de app
// pakt die parameter bij het openen op en haalt de gegevens direct op.
$("#share-btn").addEventListener("click", async () => {
  const ids = parseCveList(cveInput.value);
  // Deellink-basis: op een bestand-URL (file://,
  // dubbelklikken op index.html) is location.origin het letterlijke "null",
  // waardoor elke gedeelde link met "null/" begon. In dat geval is het eigen
  // adres (zonder oude query of hash) de basis; op http(s) blijft het de
  // vertrouwde origin+pathname-vorm.
  const basis = !location.origin || location.origin === "null"
    ? location.href.split(/[?#]/)[0]
    : `${location.origin}${location.pathname}`;
  // Nummer en versie meenemen: de ontvanger opent dan niet alleen dezelfde
  // CVE's maar dezelfde advisory. De versie valt weg als hij de standaard
  // 1.0 is (die voegt niets toe en houdt de link kort), het
  // advisorynummer alleen als het is ingevuld.
  const params = new URLSearchParams();
  params.set("cve", ids.join(","));
  const deelRef = refInput.value.trim();
  const deelVersie = versieInput.value.trim();
  if (deelRef) params.set("ref", deelRef);
  if (deelVersie && deelVersie !== "1.0") params.set("versie", deelVersie);
  const url = `${basis}?${params.toString()}`;
  try {
    await navigator.clipboard.writeText(url);
    statusT("share.gelukt", { url });
  } catch {
    statusT("share.url", { url });
  }
});

downloadBtn.addEventListener("click", () => {
  const blob = new Blob([lastMarkdown], { type: "text/markdown" });
  const a = document.createElement("a");
  a.href = URL.createObjectURL(blob);
  a.download = `${bestandsBasis()}.md`;
  a.click();
  URL.revokeObjectURL(a.href);
  historyPush(); // handmatige correcties na het exporteren vastleggen
});

// JSON-export van de opgehaalde CVE-gegevens: dezelfde compacte vorm die de
// geschiedenis en het staatsherstel gebruiken, dus precies wat de app zelf
// nodig heeft en niets meer. Bedoeld om de gegevens in een ticket, een
// script of een ander hulpmiddel te hergebruiken zonder ze uit de PDF over
// te typen. De _cached-vlag gaat eruit via dezelfde replacer als bij het
// opslaan: die zegt alleen iets tijdens de lopende generatiebeurt.
if (jsonBtn) {
  jsonBtn.addEventListener("click", () => {
    if (!advisories.length) return;
    const blob = new Blob([JSON.stringify({
      gegenereerd: new Date().toISOString(),
      ref: refInput.value.trim() || null,
      versie: versieInput.value.trim() || "1.0",
      briefTaal: briefTaal(),
      cves: advisories.map(compactAdvisory),
    }, jsonZonderCacheVlag, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${bestandsBasis()}.json`;
    a.click();
    URL.revokeObjectURL(a.href);
  });
}

// Geschiedenis: Kies een eerdere regel uit de dropdown om die advisory
// (tekst + gegevens + CVE-lijst) terug te zetten.
historySelect.addEventListener("change", () => {
  if (histDelBtn) histDelBtn.disabled = !historySelect.value;
  if (historySelect.value) historyRestore(historySelect.value);
});
if (histDelBtn) {
  histDelBtn.addEventListener("click", () => {
    if (!historySelect.value) return;
    historyDelete(historySelect.value);
    statusT("hist.verwijderd");
  });
}
if (histClearBtn) {
  histClearBtn.addEventListener("click", () => {
    historyClearAll();
    statusT("hist.gewist");
  });
}

// Vergelijken met een eerdere versie: de geselecteerde geschiedenisregel is
// het vergelijkingspunt; zonder selectie pakt renderDiff de nieuwste regel
// die van de tekst op het scherm afwijkt (bij een verse generatie dus de
// vorige versie).
if (diffBtn) {
  diffBtn.addEventListener("click", () => {
    renderDiff();
  });
}

// Controle vóór verzenden: legt de brief naast de gegevens en toont de
// bevindingen in een eigen paneel onder de knoppen.
if (controleBtn) {
  controleBtn.addEventListener("click", () => {
    renderControle();
  });
}

// KEV/EPSS verversen: alleen de twee verrijkingen opnieuw, de CVE's blijven.
if (verversBtn) {
  verversBtn.addEventListener("click", async () => {
    verversBtn.disabled = true;
    try {
      await verversKevEpss();
    } catch (e) {
      console.error("Advisory Writer: verversen van KEV/EPSS mislukt", e);
      statusT("gen.onverwacht", { reden: e.message }, true);
    } finally {
      verversBtn.disabled = false;
    }
  });
}

// Eigen naam: het labelveld is gekoppeld aan de geselecteerde regel. Wijze
// op change (Enter of blur), niet op elke toets: tiken is nog geen bewaren.
if (histLabelInput) {
  histLabelInput.addEventListener("change", () => {
    const key = historySelect.value;
    if (!key) {
      histLabelInput.value = "";
      statusT("hist.kies-eerst", null, true);
      return;
    }
    const naam = historyRename(key, histLabelInput.value);
    if (naam == null) { statusT("hist.niet-vinden", null, true); return; }
    statusT(naam ? "hist.hernoemd" : "hist.naamloos", naam ? { naam } : null);
  });
}

// ---------- PDF export (jsPDF-download, printdialoog als terugval) ----------

const PRINT_CSS = `
/* Printstijl voor de printdialoog-terugval. Paginanummers via @page-margebox
   (CSS Paged Media): Chrome/Edge 131+ en Safari tonen "pagina / totaal"
   onderaan elke printpagina; Firefox negeert margeboxen nog en print dan
   geen paginanummer (wel het eigen browser-voetteks). De jsPDF-route doet
   paginanummers en lopende kop zelf in code, onafhankelijk van de browser. */
@page { size: A4; margin: 20mm 18mm 22mm 18mm;
  @bottom-center { content: counter(page) " / " counter(pages); font-size: 9pt; color: #555; } }
body { font-family: system-ui, -apple-system, "Segoe UI", Roboto, sans-serif; color: #111; font-size: 11pt; line-height: 1.55; margin: 0; }
h1 { font-size: 16pt; border-bottom: 2.5px solid #0369a1; padding-bottom: 6px; margin: 0 0 14px; }
h2 { font-size: 12.5pt; margin: 18px 0 6px; color: #0c4a6e; page-break-after: avoid; }
h3 { font-size: 11pt; margin: 12px 0 4px; page-break-after: avoid; }
table { border-collapse: collapse; width: 100%; font-size: 9.5pt; margin: 8px 0; page-break-inside: avoid; }
th, td { border: 1px solid #999; padding: 4px 7px; text-align: left; vertical-align: top; }
th { background: #e0f2fe; }
td code { word-break: break-all; }
img { max-width: 100%; }
code { font-family: Consolas, "Courier New", monospace; font-size: 0.85em; background: #eee; padding: 0 3px; border-radius: 3px; }
blockquote { border-left: 3px solid #f59e0b; margin: 8px 0; padding: 4px 12px; background: #fffbeb; color: #333; }
a { color: #0369a1; text-decoration: none; }
hr { border: none; border-top: 1px solid #bbb; margin: 12px 0; }
ul { margin: 4px 0 8px; padding-left: 20px; }
li { margin: 2px 0; }
`;

// Zet de advisory-markdown om naar kale tekstregels met een rol per regel
// (h1 t/m h4, bul, tabel, tekst) voor de jsPDF-export: jsPDF zet zelf tekst
// en geen HTML op, dus de opmaak moet eruit en de rol bepaalt het lettertype
// in exportPdfJsPdf(). Markdown-koppelingen worden "tekst (url)", tabelrijen
// worden "cel | cel", scheidsrijen, lege regels en hr vallen weg.
// Inline-markdown kaal maken voor de tekstexports (jsPDF en Word): opmaak-
// tekens eruit, koppelingen als "tekst (url)", afbeeldingen als
// "bijschrift: url". Eén helper voor beide routes, zodat ze niet uit elkaar
// kunnen lopen. Afbeelding vóór de koppeling: geen van beide routes kan een
// extern plaatje laden, dus "![bijschrift](url)" wordt "bijschrift: url"
// (kaal bijschrift laat alleen de URL over).
function mdKaal(s) {
  return String(s)
    .replace(/`([^`]+)`/g, "$1")
    .replace(/\*\*([^*]+)\*\*/g, "$1")
    .replace(/\*([^*]+)\*/g, "$1")
    // Underscore-opmaak, met dezelfde woordgrens als in mdToHtml en
    // docxOpmaak; zonder die grens zou "snake_case" hier half verdwijnen.
    .replace(/(^|[^\w])__([^_]+)__(?=[^\w]|$)/g, "$1$2")
    .replace(/(^|[^\w])_([^_]+)_(?=[^\w]|$)/g, "$1$2")
    .replace(/!\[([^\]]*)\]\(([^)]+)\)/g, (mm, a, u) => (a ? `${a}: ${u}` : u))
    .replace(/\[([^\]]+)\]\(([^)]+)\)/g, "$1 ($2)")
    .replace(/<br\s*\/?>/g, " ")
    .replace(/\s+/g, " ")
    .trim();
}

function pdfRegels(md) {
  const kaal = mdKaal;
  const out = [];
  for (const row of String(md).split("\n")) {
    const t = row.trim();
    if (!t || /^---+$/.test(t) || (/^\|/.test(t) && /^[\s:|-]+$/.test(t))) continue;
    let m;
    if ((m = t.match(/^(#{1,4})\s+(.*)/))) { out.push({ tekst: kaal(m[2]), stijl: `h${m[1].length}` }); continue; }
    if (/^\|/.test(t)) { out.push({ tekst: t.split("|").slice(1, -1).map(kaal).join("   |   "), stijl: "tabel" }); continue; }
    if (/^- /.test(t)) { out.push({ tekst: kaal(t.slice(2)), stijl: "bul" }); continue; }
    if (/^>\s?/.test(t)) { out.push({ tekst: kaal(t.replace(/^>\s?/, "")), stijl: "tekst" }); continue; }
    out.push({ tekst: kaal(t), stijl: "tekst" });
  }
  return out;
}

// Basis van de bestandsnaam voor de .md en beide PDF's: het advisorynummer
// (of "advisory"), opgeschoond, met de versie erachter. Zonder de versie
// overschreef een herissue 1.1 de 1.0 in de downloadmap, terwijl het
// versieveld juist voor dat onderscheid bestaat. De standaardversie 1.0
// blijft eraf: die voegt niets toe en houdt bestaande downloads herkenbaar.
function bestandsBasis() {
  const ref = (refInput.value.trim() || "advisory").replace(/[^\w-]/g, "_");
  const versie = versieInput.value.trim();
  return versie && versie !== "1.0" ? `${ref}-${versie.replace(/[^\w.-]/g, "_")}` : ref;
}

// Lopende kop voor beide PDF-routes: advisorynummer of titel, kaal gemaakt
// (" ' \ < > en newlines breken een CSS-content-string in de printdialoog)
// en afgekapt op 90 tekens. Die kap is meetkunde, geen smaak: in 8,5 pt is
// 90 tekens ruimschoots binnen het tekstvlak van 174 mm (A4 min marges),
// terwijl de eerdere 120 tekens bij lange titels over de rechterrand van de
// kop liep — jsPDF wrapt de kop niet, en center-content in een margebox ook
// niet. De ellipsis tekent de afkapping aan; U+2026 zit in de WinAnsi-
// codering van de standaard-PDF-fonts en werkt in de CSS-margebox zonder meer.
function pdfKoptekst() {
  const rauw = (refInput.value.trim() || titleInput.value.trim() || "advisory")
    .replace(/["'\\<>\n\r]/g, "");
  return rauw.length > 90 ? `${rauw.slice(0, 90)}\u2026` : rauw;
}

// Gedeelde plaatjeswacht: zowel de printdialoog als de
// raster-PDF moeten wachten op afbeeldingen voordat ze aan het werk gaan. De
// printdialoog omdat een onafgemaakt stroomschemabeeld anders als lege vlek
// wordt afgedrukt; de raster-route omdat daarin de kopposities worden gemeten
// in een verborgen kopie: zolang een beeld laadt heeft het hoogte 0, dus alle
// koppen eronder staan te hoog gemeten en worden de repen op de verkeerde
// plekken afgesneden. Werkt op een document (.images) én op een element
// (querySelectorAll). De cap (standaard 3 s) voorkomt dat één onbereikbaar
// plaatje de export eindeloos ophoudt; een onafgemaakt beeld gaat dan zoals
// voorheen door.
// De uitkomst zegt WAT er gebeurde: "klaar" (alle beelden binnen, of er was
// geen beeld) of "traag" (de cap verstreken terwijl er nog een beeld
// openstond). De aanroeper kan daarmee melden dat een traag beeld als gat in
// de PDF staat in plaats van dat stil te laten gebeuren: het verschil tussen
// "er was geen plaatje" en "het plaatje kwam niet op tijd" was tot nu toe
// onzichtbaar.
function wachtOpPlaatjes(wortel, capMs = 3000) {
  return new Promise((resolve) => {
    // Een echte <img> heeft altijd addEventListener; de extra check houdt
    // de helper ook veilig voor nep-elementen zonder (zoals de
    // koppositie-stubs van de testharness, die dezelfde querySelectorAll
    // delen met de plaatjeszoek).
    const imgEls = [...(wortel.images || wortel.querySelectorAll("img"))]
      .filter((i) => i && !i.complete && typeof i.addEventListener === "function");
    if (!imgEls.length) return resolve("klaar");
    let nog = imgEls.length;
    let afgelopen = false;
    const klaar = () => {
      if (afgelopen) return;
      if (--nog <= 0) { afgelopen = true; resolve("klaar"); }
    };
    for (const i of imgEls) { i.addEventListener("load", klaar); i.addEventListener("error", klaar); }
    setTimeout(() => {
      if (afgelopen) return;
      afgelopen = true;
      resolve("traag"); // cap verstreken: er stond nog minstens één beeld open
    }, capMs);
  });
}

// Echte PDF-download via jsPDF (window.jspdf, UMD-build van de CDN): A4 met
// marges, rollen per regelsoort, paginanummers en lopende kop onderaan en
// bovenaan elke pagina. Tekstexport zonder HTML-opmaak: vetgedrukte
// CVSS-scores en tabellen worden kaal gezet, de inhoud blijft volledig.
function exportPdfJsPdf() {
  const { jsPDF } = window.jspdf;
  // Bewust geen extra opties meegegeven. De optie "useFileSaveAs" die hier
  // eerder stond, bestaat in géén enkele jsPDF-versie: de officiële type-
  // definitie van 4.x kent alleen orientation, unit, format, compress,
  // precision, filters, userUnit, encryption, putOnlyUsedFonts, hotfixes en
  // floatPrecision; onbekende opties worden door de constructor stil
  // genegeerd. Het oude Firefox-probleem waarbij een blob in het venster
  // werd geopend in plaats van gedownload (jsPDF-issue #3391) wordt
  // afgehandeld door FileSaver.js, dat jsPDF's save() zelf al gebruikt.
  const doc = new jsPDF({ unit: "mm", format: "a4" });
  const M = { l: 18, r: 18, t: 20, b: 20 }; // marges in mm
  const breed = 210 - M.l - M.r;
  const STIJLEN = {
    h1: { size: 14, weight: "bold", na: 3.2 },
    h2: { size: 11.5, weight: "bold", na: 2.6 },
    h3: { size: 10.5, weight: "bold", na: 2 },
    h4: { size: 10, weight: "bold", na: 1.8 },
    bul: { size: 10, weight: "normal", na: 1.1 },
    tabel: { size: 9, weight: "normal", na: 1.1 },
    tekst: { size: 10, weight: "normal", na: 2.6 },
  };
  const bronRegels = pdfRegels(lastMarkdown);
  let y = M.t;
  for (let i = 0; i < bronRegels.length; i++) {
    const r = bronRegels[i];
    const s = STIJLEN[r.stijl] || STIJLEN.tekst;
    doc.setFont("helvetica", s.weight);
    doc.setFontSize(s.size);
    doc.setTextColor(0);
    const indent = r.stijl === "bul" ? 5 : 0;
    const regels = doc.splitTextToSize((r.stijl === "bul" ? "\u2022 " : "") + r.tekst, breed - indent);
    const lijnH = s.size * 0.45; // pt naar mm, royaal regelinterval
    // Weeskopbescherming: een kop is nooit de laatste regel van een pagina
    // (het equivalent van page-break-after: avoid in de printstijl). Past er
    // onder hem geen enkele regel meer, dan schuift de kop door. Gemeten:
    // kop + tussenruimte + eerste regel van de opvolger.
    const isKop = /^h[1-4]$/.test(r.stijl);
    if (isKop && i + 1 < bronRegels.length) {
      const sVolg = STIJLEN[bronRegels[i + 1].stijl] || STIJLEN.tekst;
      if (y + regels.length * lijnH + s.na + sVolg.size * 0.45 > 297 - M.b) { doc.addPage(); y = M.t; }
    }
    for (const ln of regels) {
      if (y + lijnH > 297 - M.b) { doc.addPage(); y = M.t; }
      doc.text(ln, M.l + indent, y);
      y += lijnH;
    }
    y += s.na;
  }
  // Lopende kop en paginanummers op elke pagina (het equivalent van de
  // margeboxen van de printdialoog, nu browseronafhankelijk). De kop komt uit
  // pdfKoptekst(): dezelfde helper als de printdialoog, dus dezelfde
  // striping en dezelfde afkapping.
  const koptekst = pdfKoptekst();
  const nPages = doc.getNumberOfPages();
  doc.setFont("helvetica", "normal");
  doc.setFontSize(8.5);
  doc.setTextColor(110);
  for (let i = 1; i <= nPages; i++) {
    doc.setPage(i);
    doc.text(koptekst, M.l, 12);
    doc.text(`${i} / ${nPages}`, 105, 290, { align: "center" });
  }
  doc.save(`${bestandsBasis()}.pdf`);
}

// Welke route de PDF-export kiest: "jspdf" (echte download) of "printen"
// (browserprintdialoog). jsPDF wint alleen als de CDN-bibliotheek daad-
// werkelijk geladen is (window.jspdf) én het vink "PDF via printdialoog"
// uit staat; offline, CDN geblokkeerd, vink aan of een exportfout die door
// exportPdf wordt opgevangen: steeds de printdialoog. Aparte functie, zodat
// de route los testbaar is zonder een echte jsPDF te hoeven laden.
function pdfRoute() {
  const viaPrint = typeof pdfPrintInput !== "undefined" && pdfPrintInput && pdfPrintInput.checked;
  const pdfKlaar = typeof window !== "undefined" && window.jspdf && window.jspdf.jsPDF;
  return !viaPrint && pdfKlaar ? "jspdf" : "printen";
}

function exportPdf() {
  if (!lastMarkdown) return;
  if (pdfRoute() === "jspdf") {
    try {
      exportPdfJsPdf();
      statusT("pdf.jspdf-klaar");
      return;
    } catch (e) {
      // Bijv. een onverwacht markdown- of geheugenprobleem: de printdialoog
      // kan alsnog, dus de gebruiker krijgt geen dood spoor.
      console.error("Advisory Writer: jsPDF-export mislukt; printdialoog als terugval", e);
    }
  }
  exportPdfPrinten();
}

// --- paged.js in de printdialoog ------------------------------------------
// De browserprintdialoog printte het document tot nu toe met de eigen
// paginering van de browser: margeboxen (paginanummers, lopende kop) werkten
// daar niet in Firefox, en de papiere uitkomst week per browser iets af. Met
// de pagedjs-polyfill (CSS Paged Media in JS) paginéért de pagina ZELF het
// document: vaste A4-pagina-elementen met de margeboxen uit PRINT_CSS erin,
// breukbescherming op echte regelgeometrie (de 14-mm-benadering van de
// raster-snijder is dan verleden) en een identieke uitkomst in elke browser.
// De polyfill loadt in het print-iframe, niet op de app-pagina: hij
// herpagineert het document waarin hij laadt, en dat moet het afdrukdocument
// zijn met de printstijl erin. auto:false omdat de start van de paginering
// wacht tot de afbeeldingen binnen zijn (meting vóór die tijd geeft pagina's
// op de verkeerde plekken); de parent geeft het startschot.
// Tekst blijft selecteerbaar — dit is HTML, geen raster.
// SRI: pagedjs staat niet op cdnjs (zocht 27-11-2026), dus jsDelivr met de
// sha256-integrity uit de jsDelivr-pakkette-API voor exact dit bestand.
const PAGED_CDN_URL = "https://cdn.jsdelivr.net/npm/pagedjs@0.4.3/dist/paged.polyfill.min.js";
const PAGED_SRI = "sha256-9E41ptUQbYGcNBX9OFkd4E04NDQ8FOUKViuEJX4gRpI=";
// Watchdog: de paged-seinen (script klaar/mislukt) worden alleen afwacht
// zolang de afdrukbeurt nog niet uit eigen beweging print. Een CDN die noch
// laadt noch faalt (trage intranetproxy) mag de printdialoog niet
// vastzetten: na deze cap gaat de dialoog open zoals voorheen, kaal.
const PAGED_WATCHDOG_MS = 4000;

// De polyfill wordt NIET met een inline <script> in het printdocument gezet:
// sinds de Content-Security-Policy in index.html (script-src zonder
// 'unsafe-inline') zou zo'n blok stilzwijgend geblokkeerd worden en zou de
// printroute zonder paged.js doorgaan - een werking die "het doet het nog"
// zegt terwijl de paginering weg is. Daarom zet de parent (die van dezelfde
// oorsprong is en het iframe-document gewoon mag aanpassen) PagedConfig en
// pdfStartPaged zelf en hangt hij het script-element met addEventListener aan
// het DOM. PAGED_SRI en PAGED_CDN_URL blijven dezelfde gepinde bron.

function exportPdfPrinten() {
  if (!lastMarkdown) return;
  const iframe = document.createElement("iframe");
  iframe.setAttribute("aria-hidden", "true");
  Object.assign(iframe.style, { position: "fixed", right: "0", bottom: "0", width: "0", height: "0", border: "0", visibility: "hidden" });
  document.body.appendChild(iframe);

  const docTitle = (refInput.value.trim() || titleInput.value.trim() || "advisory")
    .replace(/</g, "&lt;").replace(/>/g, "&gt;");
  const doc = iframe.contentWindow.document;
  // Opruimen gebeurt via het afterprint-event van het print-iframe zelf, niet
  // meer na een vaste 1 s: print() geeft in Firefox/Safari níet blokkerend
  // terug, dus het iframe kon worden verwijderd terwijl de printdialoog nog
  // open was. afterprint vuurt pas als de printactie echt is afgerond; de
  // timeout is alleen een vangnet voor browsers zonder dat event (de vlag
  // voorkomt dubbel opruimen als beidebronnen afgaan).
  let verwijderd = false;
  const cleanup = () => {
    if (verwijderd) return;
    verwijderd = true;
    iframe.contentWindow.removeEventListener("afterprint", cleanup);
    iframe.remove();
  };
  iframe.contentWindow.addEventListener("afterprint", cleanup);
  setTimeout(cleanup, 120000); // vangnet: ná 2 min is élke afdrukbeurt klaar
  // Wacht na het load-event expliciet op de afbeeldingen in het geschreven
  // document: een stroomschema-afbeelding vanaf een trage URL (bijv. intranet)
  // was bij het afdrukken nog niet geladen en gaf dan een leeg vlek in de
  // print. Het window-load-event wacht in moderne browsers weliswaar op
  // subresources, maar de toewijzing van onload kan ook een about:blank-load
  // vangen waarop nog geen plaatjes in het document zaten — dus worden ze
  // hier zelf nagelopen (gedeelde helper met de raster-PDF, zie
  // wachtOpPlaatjes: één bron, dezelfde cap van 3 s).
  // Eén load-event kan van de about:blank-documentslag komen en één van het
  // geschreven document: print dus maximaal één keer per exportbeurt.
  let afgedrukt = false;
  const printNu = () => {
    if (afgedrukt) return;
    afgedrukt = true;
    setTimeout(() => {
      try {
        iframe.contentWindow.focus(); // nodig in sommige browsers
        iframe.contentWindow.print();
      } catch (e) {
        statusT("pdf.print-open-fout", null, true);
        cleanup(); // print ging niet open: geen afterprint om op te wachten
      }
    }, 250); // korte vertraging zodat styling is toegepast
    // Een beeld dat de cap van 3 s niet haalde, staat als lege vlek in de
    // afdruk. Dat is geen fout in de app (de URL kan traag of onbereikbaar
    // zijn), maar het is wel zichtbaar in het resultaat en dus moet het
    // gemeld worden in plaats van stil te gebeuren.
    if (plaatjesTraag) statusT("pdf.print-plaatje-traag", null, true);
  };
  // paged-machine: de print gaat pas af als ZOWEL de
  // plaatjeswacht als het paged-script zich hebben gemeld. Het script kan
  // twee kanten op eerder klaar zijn dan de plaatjes of later; beide
  // volgorde-folden hier samen in pagedProbeer. Een gemeld maar afwezig
  // Paged-object (SRI-verwerpeling zonder error-event) telt als kaal.
  const w = iframe.contentWindow;
  let plaatjesKlaar = false;
  let plaatjesTraag = false; // cap verstreken met een openstaand beeld
  let pagedGemeld = false; // script heeft zich gemeld (klaar óf mislukt)
  let pagedModus = "kaal"; // "paged" als de polyfill er werkelijk is
  let pagedGestart = false;
  const pagedProbeer = () => {
    if (afgedrukt || !plaatjesKlaar || !pagedGemeld) return;
    if (pagedModus === "paged" && typeof w.pdfStartPaged === "function") {
      if (pagedGestart) return;
      pagedGestart = true;
      clearTimeout(pagedWatchdog); // paginering loopt: die mag duren
      try { w.pdfStartPaged(); } catch { printNu(); } // pdfPagedAf print daarna
      return;
    }
    printNu(); // kaal: de browser paginéért zelf, zoals altijd
  };
  w.pdfPagedScriptKlaar = () => {
    if (!pagedGemeld) { pagedGemeld = true; pagedModus = w.Paged ? "paged" : "kaal"; }
    pagedProbeer();
  };
  w.pdfPagedScriptMislukt = () => {
    if (!pagedGemeld) { pagedGemeld = true; pagedModus = "kaal"; }
    pagedProbeer();
  };
  w.pdfPagedAf = () => printNu(); // na de paginering (succes of fout) printen
  // Vangnet: een CDN die zich noch meldt noch faalt (trage proxy), mag de
  // dialoog niet vastzetten. De watchdog dekt alleen de scriptfase; zodra
  // de paginering zelf loopt, is die overbodig en wordt hij afgelast (die
  // kan bij een lange advisory gerust langer dan de cap duren).
  const pagedWatchdog = setTimeout(printNu, PAGED_WATCHDOG_MS);
  // onload VÓÓR het schrijven toewijzen: bij document.write/close kan het
  // load-event al vóór de toewijzing afvuren, waardoor print() nooit draaide.
  iframe.onload = () => {
    wachtOpPlaatjes(doc).then((uitslag) => {
      plaatjesTraag = uitslag === "traag";
      plaatjesKlaar = true;
      pagedProbeer();
    });
  };
  doc.open();
  // Lopende kop op elke printpagina: advisorynummer/titel via een margebox,
  // zodat pagina 2 en verder herleidbaar blijven. Striping (CSS-content-
  // string breekt op " ' \) en afkapping komen uit pdfKoptekst(), dezelfde
  // helper als de jsPDF-route.
  const koptekst = pdfKoptekst();
  doc.write(
    `<!DOCTYPE html><html lang="${briefTaal()}"><head><meta charset="utf-8"><title>${docTitle}</title>` +
    `<style>${PRINT_CSS}</style>` +
    `<style>@page { @top-center { content: "${koptekst}"; font-size: 8.5pt; color: #777; } }</style>` +
    `</head><body>${previewEl.innerHTML}</body></html>`
  );
  doc.close();
  // Polyfill aanhaken zonder inline script of inline event-attributen (zie de
  // toelichting bij PAGED_CDN_URL): PagedConfig moet er staan vóór het script
  // draait (auto:false houdt de paginering tegen tot de plaatjeswacht klaar
  // is), en de start- en klaar-meldingen lopen via de callbacks hierboven.
  w.PagedConfig = { auto: false };
  w.pdfStartPaged = () => {
    try {
      const previewer = new w.Paged.Previewer();
      previewer.preview().then(() => {
        // Na het herpagineren de browsermarges op 0: de polyfill maakt
        // pagina's van exact 210x297 mm en de browser mag er bij het
        // afdrukken geen eigen marges (en dus extra pagina's) omheen zetten.
        const s = w.document.createElement("style");
        s.textContent = "@page { margin: 0; }";
        w.document.head.appendChild(s);
        w.pdfPagedAf();
      }, w.pdfPagedAf);
    } catch { w.pdfPagedAf(); }
  };
  const pagedScript = w.document.createElement("script");
  pagedScript.async = true;
  pagedScript.setAttribute("crossorigin", "anonymous");
  pagedScript.setAttribute("integrity", PAGED_SRI);
  pagedScript.src = PAGED_CDN_URL;
  pagedScript.addEventListener("load", () => w.pdfPagedScriptKlaar());
  pagedScript.addEventListener("error", () => w.pdfPagedScriptMislukt());
  w.document.head.appendChild(pagedScript);
  statusT("pdf.print-geopend");
}

// --- html2canvas: PDF "met opmaak" (tweede externe bron) ------------------
// De jsPDF-download tekent kale tekst: tabelkaders, badge-kleuren en het
// stroomschema-beeld vallen daar weg. html2canvas (CDN, async + SRI, zoals
// jsPDF) fotografeert de opgemaakte preview als raster en legt die per
// A4-pagina op een PDF: wél opmaak, maar de tekst is niet selecteerbaar en
// externe plaatjes (stroomschema vanaf een intranet zonder CORS-header)
// kunnen in de foto ontbreken. Twee terugvallen, net als bij de andere
// knoppen: de CDN-bibliotheken zijn er niet, of de run faalt →
// printdialoog. Tekenen kost seconden: vandaar de knop-op-slot tijdens de
// run (onder de PDF-knoppen is dit de trage route).
function html2canvasKlaar() {
  return typeof window !== "undefined" && typeof window.html2canvas === "function";
}

async function exportPdfMetOpmaak() {
  if (!lastMarkdown) return;
  if (!html2canvasKlaar() || !window.jspdf || !window.jspdf.jsPDF) {
    statusT("pdf.h2c-ontbreekt");
    exportPdfPrinten();
    return;
  }
  statusT("pdf.h2c-run");
  try {
    // Verborgen kopie van de preview op vaste breedte fotograferen
    // (174 mm ≈ 658 px bij 96 dpi, dezelfde marges als de jsPDF-tekstroute),
    // zodat het beeld niet meebeweegt met het browservenster.
    const bron = document.createElement("div");
    bron.style.cssText = "position:fixed;left:-9999px;top:0;width:658px;background:#fff;padding:0 6px";
    const binnen = document.createElement("div");
    binnen.className = "preview";
    binnen.innerHTML = previewEl.innerHTML;
    bron.appendChild(binnen);
    document.body.appendChild(bron);
    // De kopposities worden gelezen terwijl de kopie nog in het document
    // staat: losgemaakt is offsetTop overal 0. De kopie staat vast op top:0
    // en heeft geen verticale padding, zodat de offsetTop van de koppen
    // (ten opzichte van de kopie) één-op-één de foto ingaat, vermenigvuldigd
    // met de schaalfactor van html2canvas.
    // Canvashoogte-bewaking: één canvas mag in Chrome niet boven 16.384 px
    // komen (de praktische grens per canvaszijde; andere browsers zitten
    // lager of hoger). Boven die grens geeft html2canvas geen fout maar een
    // lege of afgekapte foto, en dan was de PDF stilzwijgend onvolledig -
    // precies bij een lange advisory, als er veel op het spel staat. Twee
    // stappen: eerst de schaal verlagen als de gemeten previewhoogte dat
    // toelaat (kwaliteitsverlies boven een harde fout), en na het tekenen
    // alsnog terugvallen op de printdialoog als de foto zelf te groot
    // blijkt — de meting kan ontbreken (geen layout, zoals in de tests) of
    // afwijken van wat html2canvas rekent.
    const MAX_CANVAS_PX = 16000; // marge onder de 16.384-grens van Chrome
    let schaal = 2;
    let canvas;
    let kopPxs = [];
    let blokOnderKanten = [];
    let traagPlaatje = false;
    try {
      // Eerst wachten op de beelden, dan pas tekenen en meten: een lui
      // stroomschemabeeld in de off-screen kopie
      // laden niet vanzelf en heeft tijdens het laden hoogte 0. html2canvas
      // zou het beeld wél tekenen (eigen imagelader), maar de offsetTop van
      // de koppen eronder was te laag gemeten en de repen snijden dan op de
      // verkeerde plekken. Dus: eager laden forceren en wachten met
      // dezelfde helper als de printdialoog (incl. diens cap van 3 s).
      for (const img of binnen.querySelectorAll("img")) img.loading = "eager";
      const plaatjesUitslag = await wachtOpPlaatjes(binnen);
      if (plaatjesUitslag === "traag") traagPlaatje = true;
      // De hoogte wordt pas NA de plaatjeswacht gemeten. Ervoor meten
      // onderschatte de preview (een beeld dat nog laadt heeft hoogte 0),
      // hield de schaal op 2 en liet de foto alsnog op de "te hoog"-terugval
      // stuiten terwijl verlagen de oplossing was.
      const gemetenHoogte = Number(bron.scrollHeight) || 0;
      if (gemetenHoogte > 0 && gemetenHoogte * schaal > MAX_CANVAS_PX) {
        schaal = Math.max(1, Math.floor(MAX_CANVAS_PX / gemetenHoogte));
      }
      canvas = await window.html2canvas(bron, { scale: schaal, useCORS: true, backgroundColor: "#ffffff" });
      if (canvas.height > MAX_CANVAS_PX) {
        throw Object.assign(
          new Error(`preview te hoog voor één canvas (${canvas.height} px)`),
          { teHoog: true }
        );
      }
      kopPxs = [...binnen.querySelectorAll("h1, h2, h3, h4")].map((el) => el.offsetTop * schaal);
      // Onderkanten van de blokken (alinea's, lijstitems, tabellen, ...) in
      // canvas-pixels, oplopend gesorteerd. De printtest van 28.11.2026
      // wees op de zwakke plek van de vaste repenknip: die sneed dwars
      // door een regel, waardoor een halve regel onder de ene en de andere
      // halve boven de volgende pagina stond (een distributeurlijn was de
      // aanleiding). De knip zoekt hieronder het laatste blok dat vóór de
      // paginagrens eindigt; koppen staan bewust níet in deze lijst: de
      // knip valt dan nooit ná een kop, dus een kop wordt nooit het eenzame
      // laatste blok van een pagina. offsetHeight mag ontbreken (test-stubs):
      // dan telt het blok als nul hoog.
      blokOnderKanten = [...binnen.querySelectorAll("p, li, blockquote, pre, table, hr")]
        .map((el) => (el.offsetTop + (el.offsetHeight || 0)) * schaal)
        .sort((a, b) => a - b);
    } finally {
      bron.remove(); // ook bij een mislukte tekening netjes opruimen
    }
    const { jsPDF } = window.jspdf;
    const doc = new jsPDF({ unit: "mm", format: "a4" }); // dezelfde kale opties als exportPdfJsPdf
    const M = { l: 18, r: 18, t: 20, b: 22 }; // marges; b ruimer voor het paginanummer
    const breed = 210 - M.l - M.r;
    const hoogte = 297 - M.t - M.b;
    // De foto wordt in repen van exact één paginahoogte gesneden; per reep
    // één losse afbeelding (één lange reep op één pagina zou uitrekken).
    // JPEG houdt de download binnen de perken; PNG kost per pagina MB's.
    const mmPerPx = breed / canvas.width;
    const pxPerPagina = Math.floor(hoogte / mmPerPx);
    // Weeskopbescherming op de repengrens: een kop die binnen KOP_HOUD mm
    // van de onderkant van een reep valt, schuift met zijn eerste
    // inhoudsregel door naar de volgende pagina; de reep wordt korter.
    // Zonder deze bescherming kon een kop eenzaam onderaan een pagina
    // eindigen terwijl de tekst eronder al op de volgende pagina stond -
    // de tekstexport en de printdialoog hadden deze bescherming al. Sinds
    // de blokknip (printtest 28.11.2026) is dit de TERUGVAL voor pagina's
    // zonder veilig blokknippunt; de blokknip doet het werk eerst.
    const KOP_HOUD = 14; // mm: kop plus ruwweg één inhoudsregel
    const kopHoudPx = KOP_HOUD / mmPerPx;
    let yPx = 0;
    for (let pagina = 0; yPx < canvas.height; pagina++) {
      if (pagina) doc.addPage();
      let reepPx = Math.min(pxPerPagina, canvas.height - yPx);
      const isRest = canvas.height - yPx <= pxPerPagina; // laatste reep: geen grens meer te beschermen
      if (!isRest) {
        const einde = yPx + reepPx;
        // Voorkeursknip (blokknip, printtest 28.11.2026): de onderkant van
        // het laatste blok dat vóór de paginagrens eindigt. Het blok dat de
        // grens zou snijden, gaat zo volledig naar de volgende pagina in
        // plaats van halverwege een regel gesplitst te worden. De onder-
        // grens op de halve pagina voorkomt een vrijwel lege pagina wanneer
        // het voorliggende blok vlak boven de grens al eindigt en het
        // volgende blok zelf hoger dan een pagina is; door het blok heen
        // knippen is dan het minste kwaad.
        let snij = -1;
        for (const b of blokOnderKanten) {
          if (b >= einde) break; // gesorteerd: hier voorbij helpt niet meer
          if (b > snij) snij = b;
        }
        if (snij > yPx + 1 && snij >= yPx + pxPerPagina * 0.5) {
          // De knip valt op de blokonderkant zelf (snij), niet één pixel
          // erboven: de reep loopt tot en met de laatste pixel van het blok.
          // Eerder stond hier `snij - yPx - 1`, waardoor de onderste pixel
          // van elk blok boven aan de volgende pagina terugkwam (onzichtbaar,
          // maar een bewuste afwijking die niemand kon terugvinden). De
          // kopsnede hieronder houdt de -1 wél: die moet de kop juist
          // buiten de reep houden.
          reepPx = snij - yPx;
        } else {
          // Terugval: de oude weeskopbescherming, anders de ruwe grens.
          let kopSnij = Infinity;
          for (const h of kopPxs) {
            if (h > yPx + 1 && h < einde && einde - h < kopHoudPx && h < kopSnij) kopSnij = h;
          }
          if (kopSnij < Infinity) reepPx = kopSnij - yPx - 1; // kop wordt eerste regel van de volgende reep
        }
      }
      const reep = document.createElement("canvas");
      reep.width = canvas.width;
      reep.height = reepPx;
      reep.getContext("2d").drawImage(canvas, 0, yPx, canvas.width, reepPx, 0, 0, canvas.width, reepPx);
      doc.addImage(reep.toDataURL("image/jpeg", 0.92), "JPEG", M.l, M.t, breed, reepPx * mmPerPx);
      yPx += reepPx;
    }
    // Lopende kop en paginanummers op elke pagina, zoals in de jsPDF- en
    // printdialoog-route: de foto zelf draagt de titel alleen op pagina 1,
    // dus pagina 2 en verder zijn zonder deze margevulling minder herleidbaar.
    const nPages = doc.getNumberOfPages();
    const koptekst = pdfKoptekst();
    doc.setFont("helvetica", "normal");
    doc.setFontSize(8.5);
    doc.setTextColor(110);
    for (let i = 1; i <= nPages; i++) {
      doc.setPage(i);
      doc.text(koptekst, M.l, 12);
      doc.text(`${i} / ${nPages}`, 105, 290, { align: "center" });
    }
    doc.save(`${bestandsBasis()}-opmaak.pdf`);
    // Een beeld dat de cap van 3 s niet haalde, staat als lege plek in de
    // foto. De PDF is verder goed, dus dit is een waarschuwing naast de
    // succesmelding, geen terugval.
    if (traagPlaatje) statusT("pdf.h2c-plaatje-traag", null, true);
    else statusT("pdf.h2c-klaar");
  } catch (e) {
    // Meestal een door CORS geblokkeerd extern plaatje in de preview of een
    // html2canvas-interne fout; de printdialoog kan in beide gevallen altijd.
    // Een te hoge preview (canvas-limiet) krijgt een eigen melding: dat is
    // geen storing maar een grens, en de printdialoog is daar de route.
    console.error("Advisory Writer: html2canvas-export mislukt; printdialoog als terugval", e);
    if (e && e.teHoog) statusT("pdf.h2c-tehoog");
    else statusT("pdf.h2c-fout");
    exportPdfPrinten();
  }
}

pdfBtn.addEventListener("click", () => {
  exportPdf();
  historyPush(); // handmatige correcties bij het exporteren vastleggen
});

// De "PDF met opmaak"-knop: async (tekenen duurt), dus de knop gaat tijdens
// de run op slot — dubbelklikken gaf anders twee downloads naast elkaar.
if (pdfOpmaakBtn) {
  pdfOpmaakBtn.addEventListener("click", async () => {
    pdfOpmaakBtn.disabled = true;
    try {
      await exportPdfMetOpmaak();
      historyPush(); // ook een opgemaakte export telt als gegenereerde versie
    } finally {
      pdfOpmaakBtn.disabled = false;
    }
  });
}

// --- Word-export (.docx) --------------------------------------------------
// Vierde uitvoerroute naast de drie PDF-routes: een echt Word-document met
// koppen, opsommingen en de CVSS-tabel als Word-elementen. Geen extra CDN en
// geen library: een .docx is een ZIP met XML erin, en sinds de app de
// markdown al naar regels ontleedt (pdfRegels) is de rest boekhouding. De
// ZIP wordt store-only geschreven (methode 0, geen deflate): het document is
// klein, de compressie wint hier weinig en een eigen deflate-implementatie
// zou een foutbron van jewelste zijn. Word, LibreOffice en Pages openen een
// store-only ZIP zonder morren.

// CRC32-tabel lui opbouwen: de export gebeurt één keer per klik, dus de
// 256 invoer kost niets en de tabel hoeft niet in het geheugen te staan als
// er nooit geëxporteerd wordt.
let crcTabel = null;
function crc32(bytes) {
  if (!crcTabel) {
    crcTabel = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
      crcTabel[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = crcTabel[(c ^ bytes[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

// UTF-8 zonder TextEncoder: die bestaat niet in elke omgeving (en niet in de
// vm-sandbox van de suite), en de omweg via encodeURIComponent is lelijker
// dan de vier regels hieronder. for...of loopt over code points, dus een
// emoji of een accent komt goed door.
function utf8Bytes(s) {
  const out = [];
  for (const ch of String(s)) {
    const c = ch.codePointAt(0);
    if (c < 0x80) out.push(c);
    else if (c < 0x800) out.push(0xc0 | (c >> 6), 0x80 | (c & 63));
    else if (c < 0x10000) out.push(0xe0 | (c >> 12), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
    else out.push(0xf0 | (c >> 18), 0x80 | ((c >> 12) & 63), 0x80 | ((c >> 6) & 63), 0x80 | (c & 63));
  }
  return new Uint8Array(out);
}

// ZIP met alleen opgeslagen bestanden. bestanden = [{ naam, data: Uint8Array }].
// De drie blokken zijn de lokale kop per bestand, de centrale map en het
// end-of-central-directory-record; de veldvolgorde staat in de ZIP-specificatie
// (PKWARE APPNOTE 4.3.6 en verder) en is hier niet te herschikken.
function zipStore(bestanden) {
  const u16 = (n) => [n & 255, (n >>> 8) & 255];
  const u32 = (n) => [n & 255, (n >>> 8) & 255, (n >>> 16) & 255, (n >>> 24) & 255];
  const delen = [];
  const centraal = [];
  let offset = 0;
  for (const b of bestanden) {
    const naam = utf8Bytes(b.naam);
    const crc = crc32(b.data);
    const kop = [
      ...u32(0x04034b50), ...u16(20), ...u16(0), ...u16(0), ...u16(0), ...u16(0),
      ...u32(crc), ...u32(b.data.length), ...u32(b.data.length),
      ...u16(naam.length), ...u16(0),
    ];
    delen.push(new Uint8Array(kop), naam, b.data);
    centraal.push({ naam, crc, lengte: b.data.length, offset });
    offset += kop.length + naam.length + b.data.length;
  }
  const cdStart = offset;
  for (const c of centraal) {
    const kop = [
      ...u32(0x02014b50), ...u16(20), ...u16(20), ...u16(0), ...u16(0), ...u16(0), ...u16(0),
      ...u32(c.crc), ...u32(c.lengte), ...u32(c.lengte),
      ...u16(c.naam.length), ...u16(0), ...u16(0), ...u16(0), ...u16(0),
      ...u32(0), ...u32(c.offset),
    ];
    delen.push(new Uint8Array(kop), c.naam);
    offset += kop.length + c.naam.length;
  }
  delen.push(new Uint8Array([
    ...u32(0x06054b50), ...u16(0), ...u16(0),
    ...u16(centraal.length), ...u16(centraal.length),
    ...u32(offset - cdStart), ...u32(cdStart), ...u16(0),
  ]));
  const totaal = delen.reduce((n, d) => n + d.length, 0);
  const uit = new Uint8Array(totaal);
  let p = 0;
  for (const d of delen) { uit.set(d, p); p += d.length; }
  return uit;
}

// XML-escaping voor de documentdelen. Stuurtekens onder 0x20 (behalve tab en
// regeleinde) zijn in XML 1.0 verboden en laten Word het bestand weigeren;
// ze komen niet uit de brief maar kunnen via een geplakte CVE-beschrijving
// binnenkomen.
function xmlEsc(s) {
  return String(s)
    .replace(/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/g, "")
    .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

// Registry van externe koppelingen voor één document. Een hyperlink in OOXML
// bestaat uit twee helften: een w:hyperlink met een relatie-id in het
// document, en een Relationship met TargetMode="External" in
// word/_rels/document.xml.rels. De teller begint bij 3 omdat rId1 en rId2 in
// dat relatiebestand al door styles.xml en numbering.xml bezet zijn.
function docxLinks() {
  const volgorde = [];
  const ids = new Map();
  return {
    id(url) {
      const sleutel = String(url);
      if (!ids.has(sleutel)) {
        ids.set(sleutel, `rId${ids.size + 3}`);
        volgorde.push(sleutel);
      }
      return ids.get(sleutel);
    },
    lijst: () => volgorde.map((url) => ({ id: ids.get(url), url })),
  };
}

// Inline-opmaak naar Word-runs: **vet**, *cursief* en `code` worden eigen
// runs, de rest is gewone tekst. Koppelingen worden een run met een url, die
// docxRunXml in een w:hyperlink wikkelt; afbeeldingen worden "bijschrift:
// url" met de url als koppeling (dezelfde omzetting als de jsPDF-route, maar
// hier klikbaar). Kale URL's worden ook gekoppeld: de referentielijst en de
// distributeurtrackers bestaan daar volledig uit.
// De opmaakset is precies die van mdToHtml (één asterisk cursief, twee vet,
// backtick code), maar de ontleding gaat in twee fasen: eerst koppelingen en
// afbeeldingen, daarna de inline-opmaak via docxOpmaak(). Die tweede fase
// werkt met merktekens in drie passes, en dat is nodig voor geneste opmaak.
// De CVSS-toelichting bij een oudere CVE is *Let op: **9.8 (Kritiek)***, en
// één gecombineerde regex at daar de eerste asterisk van het vetpaar op,
// waarna er losse sterretjes in het Word-document stonden.
function docxOpmaak(tekst) {
  const bewaard = [];
  const bewaar = (t, vlag) => {
    bewaard.push({ tekst: t, ...vlag });
    return `\u0000${bewaard.length - 1}\u0000`;
  };
  // Code eerst, dan vet, dan cursief: dezelfde volgorde als mdToHtml, zodat
  // de preview en het Word-document dezelfde tekst zien. Na de vetpass staat
  // er een merkteken zonder asterisken, dus kan de cursiefpass daar gewoon
  // omheen lopen.
  const metMerk = String(tekst)
    .replace(/`([^`]+)`/g, (mm, t) => bewaar(t, { code: true }))
    .replace(/\*\*([^*]+)\*\*/g, (mm, t) => bewaar(t, { vet: true }))
    .replace(/\*([^*]+)\*/g, (mm, t) => bewaar(t, { cursief: true }))
    // De underscorevorm, met dezelfde woordgrens als in mdToHtml: een
    // underscore midden in een woord is een naam en geen opmaak. Het teken
    // vóór de opening blijft staan (het is meestal een spatie).
    .replace(/(^|[^\w])__([^_]+)__(?=[^\w]|$)/g, (mm, voor, t) => voor + bewaar(t, { vet: true }))
    .replace(/(^|[^\w])_([^_]+)_(?=[^\w]|$)/g, (mm, voor, t) => voor + bewaar(t, { cursief: true }));
  const uit = [];
  // Merktekens weer uitpakken en de vlaggen samenvoegen: vet binnen cursief
  // blijft dan beide, wat bij een enkelvoudige pass onmogelijk was.
  const pak = (stuk, vlaggen) => {
    for (const d of stuk.split(/(\u0000\d+\u0000)/)) {
      if (!d) continue;
      const merk = d.match(/^\u0000(\d+)\u0000$/);
      if (!merk) { uit.push({ tekst: d, ...vlaggen }); continue; }
      const binnen = bewaard[Number(merk[1])];
      const samen = { ...vlaggen };
      for (const k of ["vet", "cursief", "code"]) if (binnen[k]) samen[k] = true;
      pak(binnen.tekst, samen);
    }
  };
  pak(metMerk, {});
  return uit;
}

function docxRuns(tekst) {
  const bron = String(tekst).replace(/<br\s*\/?>/g, " ");
  const runs = [];
  const voeg = (t, extra) => {
    if (!t) return;
    runs.push(extra ? { tekst: t, ...extra } : { tekst: t });
  };
  const re = /!\[([^\]]*)\]\(([^)]+)\)|\[([^\]]+)\]\(([^)]+)\)/g;
  let laatste = 0;
  let m;
  while ((m = re.exec(bron))) {
    if (m.index > laatste) voeg(bron.slice(laatste, m.index));
    if (m[2] !== undefined) {
      if (m[1]) voeg(`${m[1]}: `);
      voeg(m[2], { url: m[2] });
    } else if (m[3] !== undefined) {
      voeg(m[3], { url: m[4] });
    }
    laatste = m.index + m[0].length;
  }
  if (laatste < bron.length) voeg(bron.slice(laatste));
  // Tweede fase: inline-opmaak en kale URL's op de overgebleven tekst. Een
  // run die al opmaak draagt blijft zoals hij is: een URL in een codeblok
  // hoort geen koppeling te worden.
  const uit = [];
  for (const r of runs) {
    if (r.url) { uit.push(r); continue; }
    for (const d of docxOpmaak(r.tekst)) {
      if (d.vet || d.cursief || d.code) { uit.push(d); continue; }
      for (const stuk of d.tekst.split(/(https?:\/\/[^\s<>()]+)/)) {
        if (!stuk) continue;
        uit.push(/^https?:\/\//.test(stuk) ? { tekst: stuk, url: stuk } : { tekst: stuk });
      }
    }
  }
  return uit.length ? uit : [{ tekst: "" }];
}

// Eén run. Een run met een url gaat in een w:hyperlink; de relatie-id komt
// uit de registry van buildDocx, zodat elke URL precies één relatie krijgt en
// dezelfde URL twee keer naar dezelfde id wijst.
const docxRunXml = (r, links) => {
  // Opmaakvlaggen stapelen: een run kan vet én cursief zijn (vet binnen een
  // cursieve regel, zoals in de CVSS-toelichting). Code en koppeling sluiten
  // de andere vlaggen uit; die komen uit een eigen tak van de ontleding.
  let rpr = "";
  if (r.code) rpr = '<w:rPr><w:rFonts w:ascii="Consolas" w:hAnsi="Consolas"/></w:rPr>';
  else if (r.url) rpr = '<w:rPr><w:rStyle w:val="Hyperlink"/></w:rPr>';
  else if (r.vet || r.cursief) rpr = `<w:rPr>${r.vet ? "<w:b/>" : ""}${r.cursief ? "<w:i/>" : ""}</w:rPr>`;
  const run = `<w:r>${rpr}<w:t xml:space="preserve">${xmlEsc(r.tekst)}</w:t></w:r>`;
  return r.url && links ? `<w:hyperlink r:id="${links.id(r.url)}" w:history="1">${run}</w:hyperlink>` : run;
};

const docxAlinea = (tekst, stijl, extraPPr = "", links = null) =>
  `<w:p><w:pPr>${stijl ? `<w:pStyle w:val="${stijl}"/>` : ""}${extraPPr}</w:pPr>` +
  `${docxRuns(tekst).map((r) => docxRunXml(r, links)).join("")}</w:p>`;

const docxKop = (niveau, tekst, links) => docxAlinea(tekst, `Kop${niveau}`, "", links);

// Opsomming met een echte Word-lijst (numPr verwijst naar de bullet-definitie
// in numbering.xml), niet naar een bullet-teken in de tekst: dan blijft de
// lijst in Word een lijst, met de inspringing die erbij hoort.
const docxBullet = (tekst, links) =>
  docxAlinea(tekst, "Lijst", '<w:numPr><w:ilvl w:val="0"/><w:numId w:val="1"/></w:numPr>', links);

// Tabel als echte w:tbl met randen; de eerste rij is de kopregel (vet,
// lichtblauw, zoals de printstijl). Kolombreedtes blijven auto: Word rekent
// ze zelf uit op de paginabreedte, wat bij twee kolommen (CVE, CVSS) het
// beste resultaat geeft.
function docxTabel(rijen, links) {
  if (!rijen.length) return "";
  const rand = '<w:tblBorders>' + ["top", "left", "bottom", "right", "insideH", "insideV"]
    .map((z) => `<w:${z} w:val="single" w:sz="4" w:space="0" w:color="999999"/>`).join("") + "</w:tblBorders>";
  const cel = (tekst, kop) =>
    `<w:tc><w:tcPr>${kop ? '<w:shd w:val="clear" w:fill="E0F2FE"/>' : ""}</w:tcPr>` +
    `${docxAlinea(tekst, kop ? "KopTabel" : null, "", links)}</w:tc>`;
  const body = rijen.map((cellen, i) =>
    `<w:tr>${cellen.map((c) => cel(c, i === 0)).join("")}</w:tr>`).join("");
  return `<w:tbl><w:tblPr><w:tblW w:w="0" w:type="auto"/>${rand}</w:tblPr>${body}</w:tbl>`;
}

// De acht delen van een minimaal .docx-pakket (het inhoudstype-overzicht,
// twee relatiebestanden, het document zelf, stijlen, nummering en de twee
// eigenschappen-bestanden). De relatie-IDS zijn lokaal per relatiebestand,
// dus rId1 in _rels/.rels en rId1 in word/_rels/document.xml.rels wijzen
// naar verschillende dingen; dat is geen fout maar het OPC-model.
function docxPakket(documentXml, titel, links = []) {
  const nu = new Date().toISOString().replace(/\.\d+Z$/, "Z");
  const kop = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>';
  const W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"';
  return [
    { naam: "[Content_Types].xml", xml: kop +
      '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">' +
      '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>' +
      '<Default Extension="xml" ContentType="application/xml"/>' +
      '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>' +
      '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>' +
      '<Override PartName="/word/numbering.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.numbering+xml"/>' +
      '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>' +
      '<Override PartName="/docProps/app.xml" ContentType="application/vnd.openxmlformats-officedocument.extended-properties+xml"/>' +
      "</Types>" },
    { naam: "_rels/.rels", xml: kop +
      '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>' +
      '<Relationship Id="rId3" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/extended-properties" Target="docProps/app.xml"/>' +
      "</Relationships>" },
    { naam: "word/document.xml", xml: documentXml },
    { naam: "word/_rels/document.xml.rels", xml: kop +
      '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">' +
      '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>' +
      '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/numbering" Target="numbering.xml"/>' +
      // Externe koppelingen: TargetMode="External" is wat een ZIP-lezer
      // vertelt dat het doel geen deel van het pakket is. Zonder deze
      // relaties verwijst w:hyperlink naar een id dat niet bestaat en toont
      // Word de link als platte tekst (of weigert het bestand).
      links.map((l) => `<Relationship Id="${l.id}" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/hyperlink" Target="${xmlEsc(l.url)}" TargetMode="External"/>`).join("") +
      "</Relationships>" },
    { naam: "word/styles.xml", xml: kop +
      `<w:styles ${W}>` +
      '<w:docDefaults><w:rPrDefault><w:rPr><w:rFonts w:ascii="Calibri" w:hAnsi="Calibri"/><w:sz w:val="22"/></w:rPr></w:rPrDefault></w:docDefaults>' +
      '<w:style w:type="paragraph" w:default="1" w:styleId="Normaal"><w:name w:val="Normal"/></w:style>' +
      '<w:style w:type="paragraph" w:styleId="Kop1"><w:name w:val="heading 1"/><w:basedOn w:val="Normaal"/><w:pPr><w:spacing w:before="240" w:after="120"/><w:outlineLvl w:val="0"/></w:pPr><w:rPr><w:b/><w:sz w:val="32"/></w:rPr></w:style>' +
      '<w:style w:type="paragraph" w:styleId="Kop2"><w:name w:val="heading 2"/><w:basedOn w:val="Normaal"/><w:pPr><w:spacing w:before="200" w:after="80"/><w:outlineLvl w:val="1"/></w:pPr><w:rPr><w:b/><w:sz w:val="25"/></w:rPr></w:style>' +
      '<w:style w:type="paragraph" w:styleId="Kop3"><w:name w:val="heading 3"/><w:basedOn w:val="Normaal"/><w:pPr><w:spacing w:before="160" w:after="60"/><w:outlineLvl w:val="2"/></w:pPr><w:rPr><w:b/><w:sz w:val="22"/></w:rPr></w:style>' +
      '<w:style w:type="paragraph" w:styleId="Kop4"><w:name w:val="heading 4"/><w:basedOn w:val="Normaal"/><w:pPr><w:spacing w:before="140" w:after="60"/><w:outlineLvl w:val="3"/></w:pPr><w:rPr><w:b/><w:i/><w:sz w:val="22"/></w:rPr></w:style>' +
      '<w:style w:type="paragraph" w:styleId="Lijst"><w:name w:val="List Paragraph"/><w:basedOn w:val="Normaal"/><w:pPr><w:spacing w:after="40"/></w:pPr></w:style>' +
      '<w:style w:type="paragraph" w:styleId="KopTabel"><w:name w:val="Table Header"/><w:basedOn w:val="Normaal"/><w:rPr><w:b/></w:rPr></w:style>' +
      // Tekenstijl voor koppelingen: docxRunXml zet w:rStyle op elke run met
      // een url. Zonder deze stijl is de link wel klikbaar maar niet te
      // onderscheiden van gewone tekst.
      '<w:style w:type="character" w:styleId="Hyperlink"><w:name w:val="Hyperlink"/><w:rPr><w:color w:val="0563C1"/><w:u w:val="single"/></w:rPr></w:style>' +
      "</w:styles>" },
    { naam: "word/numbering.xml", xml: kop +
      `<w:numbering ${W}>` +
      '<w:abstractNum w:abstractNumId="0"><w:lvl w:ilvl="0"><w:start w:val="1"/><w:numFmt w:val="bullet"/>' +
      '<w:lvlText w:val="\u2022"/><w:lvlJc w:val="left"/><w:pPr><w:ind w:left="360" w:hanging="360"/></w:pPr></w:lvl></w:abstractNum>' +
      '<w:num w:numId="1"><w:abstractNumId w:val="0"/></w:num>' +
      "</w:numbering>" },
    { naam: "docProps/core.xml", xml: kop +
      '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" ' +
      'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" ' +
      'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">' +
      `<dc:title>${xmlEsc(titel)}</dc:title><dc:creator>Advisory Writer</dc:creator>` +
      `<cp:lastModifiedBy>Advisory Writer</cp:lastModifiedBy>` +
      `<dcterms:created xsi:type="dcterms:W3CDTF">${nu}</dcterms:created>` +
      `<dcterms:modified xsi:type="dcterms:W3CDTF">${nu}</dcterms:modified>` +
      "</cp:coreProperties>" },
    { naam: "docProps/app.xml", xml: kop +
      '<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties">' +
      "<Application>Advisory Writer</Application></Properties>" },
  ];
}

// Markdown naar een .docx als Uint8Array. De ontleding volgt pdfRegels:
// koppen, opsommingen, tabelrijen en gewone alinea's; lege regels, --- en de
// scheidsrij van een tabel vallen weg. Een tabel wordt pas gesloten als er
// een niet-tabelregel komt, zodat aansluitende | regels één tabel worden.
function buildDocx(md) {
  const body = [];
  const links = docxLinks(); // verzamelt de externe koppelingen van dit document
  let tabel = null;
  const sluitTabel = () => {
    if (!tabel) return;
    body.push(docxTabel(tabel, links));
    tabel = null;
  };
  for (const rauw of String(md).split("\n")) {
    const t = rauw.trim();
    if (!t) { sluitTabel(); continue; }
    if (/^\|/.test(t)) {
      if (/^[\s:|-]+$/.test(t)) continue; // scheidsrij
      if (!tabel) tabel = [];
      tabel.push(t.split("|").slice(1, -1).map((c) => c.trim()));
      continue;
    }
    sluitTabel();
    let m;
    if ((m = t.match(/^(#{1,4})\s+(.*)/))) { body.push(docxKop(m[1].length, m[2], links)); continue; }
    if (/^- /.test(t)) { body.push(docxBullet(t.slice(2), links)); continue; }
    if (/^---+$/.test(t)) continue;
    body.push(docxAlinea(t, null, "", links));
  }
  sluitTabel();
  // xmlns:r is niet optioneel: w:hyperlink draagt r:id, en een prefix die
  // niet op het document-element is gedeclareerd maakt de XML niet
  // welgevormd. Word weigert dan het hele bestand met "No namespace
  // defined for r" in plaats van alleen de koppeling te negeren.
  const W = 'xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" ' +
    'xmlns:r="http://schemas.openxmlformats.org/officeDocument/2006/relationships"';
  const documentXml = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>' +
    `<w:document ${W}><w:body>${body.join("")}` +
    '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/>' +
    '<w:pgMar w:top="1134" w:right="1134" w:bottom="1134" w:left="1134" w:header="709" w:footer="709"/>' +
    "</w:sectPr></w:body></w:document>";
  const titel = refInput.value.trim() || titleInput.value.trim() || "advisory";
  const bestanden = docxPakket(documentXml, titel, links.lijst())
    .map((b) => ({ naam: b.naam, data: utf8Bytes(b.xml) }));
  return zipStore(bestanden);
}

function exportDocx() {
  if (!lastMarkdown) return;
  try {
    const bytes = buildDocx(lastMarkdown);
    const blob = new Blob([bytes], { type: "application/vnd.openxmlformats-officedocument.wordprocessingml.document" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = `${bestandsBasis()}.docx`;
    a.click();
    URL.revokeObjectURL(a.href);
    statusT("docx.klaar");
    historyPush(); // een Word-export telt net als de andere routes als versie
  } catch (e) {
    // Geen terugvalroute: de .md-download en de drie PDF-routes staan er
    // altijd naast. Wel een melding, want een stille mislukking is hier
    // precies verkeerd (de gebruiker denkt dat hij een bestand heeft).
    console.error("Advisory Writer: Word-export mislukt", e);
    statusT("docx.fout", null, true);
  }
}

if (docxBtn) docxBtn.addEventListener("click", exportDocx);

// De tabs zijn toggle-knoppen: naast de class wordt ook aria-pressed gezet,
// zodat een schermlezer meldt welke weergave actief is.
$("#tab-preview").addEventListener("click", () => {
  $("#tab-preview").classList.add("active"); $("#tab-raw").classList.remove("active");
  $("#tab-preview").setAttribute("aria-pressed", "true"); $("#tab-raw").setAttribute("aria-pressed", "false");
  previewEl.classList.remove("hidden"); rawEl.classList.add("hidden");
});
$("#tab-raw").addEventListener("click", () => {
  $("#tab-raw").classList.add("active"); $("#tab-preview").classList.remove("active");
  $("#tab-raw").setAttribute("aria-pressed", "true"); $("#tab-preview").setAttribute("aria-pressed", "false");
  rawEl.classList.remove("hidden"); previewEl.classList.add("hidden");
});

// Sneltoets Ctrl/Cmd+Enter: genereren vanuit elk veld, zodat de
// belangrijkste actie van de app niet per se een muisclick vraagt. De
// handler hangt op document, want de gebruiker typt in het CVE-veld, in
// een beschrijving of in een briefveld. Twee uitsluitingen: loopt er al een
// generatie (fetchBtn.disabled), dan doet de toets niets, en in een
// invoerveld waar Enter zelf betekenis heeft (een textarea) blijft de
// toets ook staan, want Ctrl/Cmd+Enter voegt daar geen regel toe.
document.addEventListener("keydown", (e) => {
  if (!(e.ctrlKey || e.metaKey) || e.key !== "Enter") return;
  if (fetchBtn.disabled) return;
  e.preventDefault();
  generate();
});

// defaults: eerst opgeslagen velden herstellen, daarna alleen nog lege
// velden voorzien van een automatische standaardwaarde.
initFieldMemory();
vertaalUi(); // bediening in de (herstelde of automatische) interface-taal
const urlParams = new URLSearchParams(location.search);
const urlCve = urlParams.get("cve");
// ref en versie uit de deellink: de ontvanger opent dezelfde advisory, niet
// alleen dezelfde nummers. Beide zijn vrije tekst uit de URL en belanden in
// de brief zoals elk ingevuld veld — dezelfde vertrouwensgrens als het
// CVE-veld, en de preview escapet ze.
const urlRef = urlParams.get("ref");
const urlVersie = urlParams.get("versie");
if (urlRef) refInput.value = urlRef;
if (urlVersie) versieInput.value = urlVersie;
if (urlCve) {
  // Via de deellink geplakte rommel (puntjes, losse komma's) netjes opschonen;
  // onbruikbare stukjes laten we achter, want de rest van de app leest de
  // ruwe invoer en moet dezelfde nummers zien als de URL.
  const ids = parseCveList(urlCve);
  cveInput.value = ids.length ? ids.join("\n") : urlCve.trim();
}
if (!cveInput.value.trim()) cveInput.value = "CVE-2026-123158";
if (!dateInput.value.trim()) dateInput.value = nowNl();
if (!versieInput.value.trim()) versieInput.value = "1.0";
loadDisclaimer(); // statusmelding bij openen van de pagina
renderHistory(); // geschiedenisdropdown vullen (indien aanwezig)

if (urlCve) {
  generate(); // gedeelde link: direct ophalen
} else {
  restoreState(); // laatste resultaat terugzetten (indien aanwezig)
}

// Testhaak: de UI-suite leest de interne API van de app
// zelf, in plaats van dat de harness een lange lijst functienamen achter de
// bron plakt. Alleen actief wanneer de harness de vlag zet vóór het laden;
// in de browser staat de vlag er niet en gebeurt er niets. Het voordeel is
// de plaats van een fout: wordt hier een functie hernoemd, dan faalt deze
// lijst — de plek waar de naam hoort te staan — in plaats van een
// ReferenceError ergens in de testinfrastructuur. De drie haken onderaan
// (setKevMap, kevKoelUit, epssKoelUit, kevState, resetKevState,
// setAdvisories, getAdvisories, setLastMarkdown) zijn testhaken: ze geven
// de suite greep op modulevariabelen die anders onbereikbaar zijn.
if (typeof globalThis !== "undefined" && globalThis.__ADVISORY_WRITER_TEST__) {
  globalThis.__api = {
    maxSeverity, cveStatus, kevInfo, kevStatusText, parseSsvc, impactFromCvss,
    patchLine, extractProducts, extractCwes, discardedCveTokens, parseCveList,
    cleanCveToken, nvdStapMs, fetchJson, fetchCveProgram, benoemProducten, nowNl,
    nlDate, briefDatum, kaartDatum, datumNaarTekst, hrefToegestaan,
    buildMarkdown, groepeerReferenties, compactAdvisory, compactConfigurations, fetchCve, fetchNvdBatch,
    NVD_BATCH_MAX, clearCveCache, netIndexen,
    historyPush, historyRead, historyRestore, historyDelete, historyClearAll,
    historyRename, geschiedenisOptieTekst, generate, mdToHtml,
    regelDiff, diffDoel, renderDiff, controleerAdvisory, renderControle,
    bevatEenVan, CONTROLE_ALTERNATIEVEN,
    verversKevEpss,
    epssUitRespons, laadEpss, clearEpssCache, epssInfo, epssRegelTekst,
    distributeurRegels, extraTrackers, isExtraTrackerUrl, loadKev, taalVoorkeur,
    clearKevCache, wachtOpPlaatjes,
    kiesBeschrijving, UI_TEKSTEN,
    pdfRegels, pdfRoute, pdfKoptekst, bestandsBasis, exportPdfJsPdf, captureFields,
    mdKaal, crc32, utf8Bytes, zipStore, xmlEsc, docxOpmaak, docxRuns, buildDocx, docxPakket, exportDocx,
    stroomRegelTekst, stroomWaarschuwing, toonStroomStatus, html2canvasKlaar,
    exportPdfMetOpmaak, exportPdfPrinten, setStatus,
    uiTaal, T, vertaalUi, statusT, herhaalStatus, renderCveCards, ernstLabel,
    briefTaal, B, BRIEF_TEKSTEN,
    setKevMap: (m) => { kevMap = m; },
    kevKoelUit: () => { kevFailedAt = 0; },
    epssKoelUit: () => { epssFailedAt = 0; },
    kevState: () => ({ map: kevMap ? kevMap.size : null, failed: kevFailed }),
    resetKevState: () => {
      clearKevCache();
    },
    setAdvisories: (a) => { advisories = a; },
    getAdvisories: () => advisories,
    setLastMarkdown: (s) => { lastMarkdown = s; },
    // Testhaak: de zichtbaarheid van de retry-knop is een toestand, geen
    // DOM-eigenschap. De suite leest hem hier in plaats van de classList van
    // de stub te ontleden.
    retryKnopVisible: () => retryKnopVisible,
  };
}
