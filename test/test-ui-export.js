/* UI-suite, deel 2 van 4: PDF-EXPORT (secties 21 t/m 25b, 35 en 46).
   jsPDF-loop en kop-helper, geschiedenislabel, stroomschema, de
   html2canvas-raster-export met weeskop- en blokknip, en de plaatjeswacht.
   Zelfde sandbox en check-hulp als de kern (harness.js); de secties delen
   de levende app-state binnen dit bestand, net zoals ze dat in de
   voormalige énkele suite onderling deden. Alle wachttijden in deze
   bestanden staan op de TIJD_SCHAAL-schaal van de harness (0,1). */
"use strict";

const {
  noop, cachedStub, sandbox, src, htmlSrc, cssSrc, api, statusWrites, cvePatch,
  check, registreerSuite,
} = require("./harness.js");

const {
  pdfRegels, pdfRoute, pdfKoptekst, bestandsBasis, exportPdfJsPdf, captureFields,
  geschiedenisOptieTekst, historyPush, historyRead, historyRestore, historyRename,
  setAdvisories, setLastMarkdown, buildMarkdown, mdToHtml,
  html2canvasKlaar, exportPdfMetOpmaak,
} = api;

// De prioriteit-select staat in de echte browser op "auto"; de stub is leeg,
// en een lege prioriteit zou titels onterecht "Belangrijke" maken.
cachedStub("#prioriteit-select").value = "auto";

const kantEnKlaar = (async () => {

  // --- 21. jsPDF: PDF-download met printdialoog als terugval ---------------
  // pdfRegels is de pure converter markdown -> regels met rol (h1 t/m h4,
  // bul, tabel, tekst); jsPDF zelf heeft in de testomgeving geen window en
  // drukt dus niets, maar de conversie en de routeknop zijn volledig testbaar.
  check("pdfRegels: kop, bul, tabel en koppeling kaalgemaakt, scheidsrij overgeslagen",
    pdfRegels("# Titel\n\n- **vet** item\n| A | B |\n| --- | --- |\n| 1 | [klik](https://x) |\n"),
    [
      { tekst: "Titel", stijl: "h1" },
      { tekst: "vet item", stijl: "bul" },
      { tekst: "A   |   B", stijl: "tabel" },
      { tekst: "1   |   klik (https://x)", stijl: "tabel" },
    ]);
  check("pdfRegels: inline-opmaak kaal, hr overgeslagen, blockquote als tekst",
    [pdfRegels("**dik** tekst en `code`")[0],
     pdfRegels("> citaat\n---").map((r) => r.tekst)],
    [{ tekst: "dik tekst en code", stijl: "tekst" }, ["citaat"]]);
  // Routeknop: jsPDF alleen als de CDN-bibliotheek er is én het vink uit staat.
  check("pdfRoute: zonder geladen jsPDF altijd de printdialoog",
    pdfRoute(), "printen");
  sandbox.window = { jspdf: { jsPDF: class {} } };
  check("pdfRoute: jsPDF geladen -> echte PDF-download",
    pdfRoute(), "jspdf");
  cachedStub("#pdf-print").checked = true;
  check("pdfRoute: vink 'PDF via printdialoog' heeft voorrang",
    pdfRoute(), "printen");
  delete sandbox.window;
  cachedStub("#pdf-print").checked = false;
  check("jsPDF: CDN-script in index.html vóór app.js en vink in de knoppenrij",
    [htmlSrc.includes("jspdf.umd.min.js") &&
     htmlSrc.indexOf("jspdf.umd.min.js") < htmlSrc.indexOf('src="app.js"'),
     /id="pdf-print"/.test(htmlSrc) && htmlSrc.includes("PDF via printdialoog")],
    [true, true]);
  // Startgedrag en toeleveringsketen: de CDN mag de app niet kunnen blokkeren
  // en de script is gepind. async is veilig omdat pdfRoute() pas op klikmoment
  // naar window.jspdf kijkt; zonder async wacht app.js op de CDN en is een
  // trage of geblokkeerde CDN een lege, onbedienbare pagina.
  const jspdfTag = htmlSrc.match(/<script[^>]*jspdf[^>]*>/)[0];
  check("jsPDF: CDN-script is async geladen (app wacht er niet op)",
    /\basync\b/.test(jspdfTag), true);
  check("jsPDF: CDN-script is SRI-gepind (integrity sha512 + crossorigin)",
    [/integrity="sha512-[A-Za-z0-9+/=]{60,}"/.test(jspdfTag),
     /crossorigin="anonymous"/.test(jspdfTag)], [true, true]);
  check("jsPDF: export kiest de route en valt terug op de printdialoog",
    [/pdfRoute\(\) === "jspdf"/.test(src) && /exportPdfJsPdf\(\)/.test(src) &&
     /exportPdfPrinten\(\)/.test(src),
     /jsPDF-export mislukt; printdialoog als terugval/.test(src)],
    [true, true]);
  // De voorkeur is een browservoorkeur: hij wordt onthouden (MEMORIZED_FIELDS),
  // maar reist niet mee in het geschiedenis-snapshot (net als de API-sleutel).
  check("geschiedenis: 'PDF via printdialoog' blijft buiten het veldsnapshot",
    Object.prototype.hasOwnProperty.call(captureFields(), "pdf-print"), false);

  // --- 22. pdfKoptekst en de layoutloop van exportPdfJsPdf ----------------
  // De helper is puur en dus direct testbaar; de layoutloop draait tegen een
  // namaak-jsPDF die elke doc-aanroep noteert (de
  // loop zelf draaide nog nooit in de tests). De namaak wrapt niet (één regel
  // per tekst) en telt tekenposities per pagina mee.
  cachedStub("#advisory-ref").value = "";
  cachedStub("#advisory-title").value = ""; // restwaarde uit eerdere secties wissen
  check("pdfKoptekst: zonder invulling de kaale standaard 'advisory'", pdfKoptekst(), "advisory");
  cachedStub("#advisory-ref").value = "ADV-<1>";
  check("pdfKoptekst: striping van \" ' \\ < > (CSS-content-string en PDF-kop)", pdfKoptekst(), "ADV-1");
  cachedStub("#advisory-ref").value = "A".repeat(120);
  const kopLang = pdfKoptekst();
  check("pdfKoptekst: afgekapt op 90 tekens + ellipsis (91 totaal, past binnen 174 mm)",
    [kopLang.length, kopLang.endsWith("\u2026")], [91, true]);
  cachedStub("#advisory-ref").value = "";

  let laatsteDoc = null;
  class FakeJsPdf {
    constructor() { this.pages = [[]]; this._i = 0; laatsteDoc = this; }
    setFont() {}
    setFontSize() {}
    setTextColor() {}
    splitTextToSize(t) { return [t]; } // één regel per tekst: voorspelbaar y-drukwerk
    text(t, x, y) { this.pages[this._i].push({ t, x, y }); }
    addPage() { this.pages.push([]); this._i = this.pages.length - 1; }
    getNumberOfPages() { return this.pages.length; }
    setPage(i) { this._i = i - 1; }
    save(naam) { this._naam = naam; }
  }
  sandbox.window = { jspdf: { jsPDF: FakeJsPdf } };
  cachedStub("#advisory-ref").value = "ADV-2026-001";
  // 44 bullettes (elk 5,6 mm: 4,5 lijn + 1,1 ruimte) laten de y op 266,4 mm
  // eindigen: de kop (11,5 pt) past dan zélf nog nét op pagina 1 (tot 277 mm),
  // maar de eerste regel ervonder niet meer. Zonder weeskopbescherming zou
  // de kop dan als eenzame laatste regel onder pagina 1 staan; met de
  // bescherming schuift hij met de tekst mee naar pagina 2.
  const buls = Array.from({ length: 44 }, (_, i) => `- bol ${i + 1}`).join("\n");
  setLastMarkdown(`${buls}\n\n## Kop twee\n\nna de kop\n`);
  exportPdfJsPdf();
  const pg = laatsteDoc.pages;
  check("jsPDF-loop: paginering bij overloop (44 bul + kop + tekst over twee pagina's)",
    pg.length, 2);
  check("jsPDF-loop: lopende kop en paginanummer op elke pagina",
    pg.map((p) => [p.some((d) => d.t === "ADV-2026-001"),
      p.some((d) => d.t === "1 / 2" || d.t === "2 / 2")]),
    [[true, true], [true, true]]);
  check("jsPDF-loop: weeskopbescherming — de kop staat volledig op pagina 2, niet eenzaam onderaan pagina 1",
    [pg[0].some((d) => d.t === "Kop twee"), pg[1].some((d) => d.t === "Kop twee")], [false, true]);
  check("jsPDF-loop: bestandsnaam volgt het advisorynummer", laatsteDoc._naam, "ADV-2026-001.pdf");
  // De versie hoort in de bestandsnaam: zonder dat overschreef een herissue
  // 1.1 de 1.0 in de downloadmap, terwijl het versieveld juist voor dat
  // onderscheid bestaat. De standaardversie 1.0 blijft eraf.
  cachedStub("#advisory-versie").value = "1.1";
  check("bestandsnaam: een herissue krijgt de versie achter het nummer",
    bestandsBasis(), "ADV-2026-001-1.1");
  cachedStub("#advisory-versie").value = "1.0";
  check("bestandsnaam: de standaardversie 1.0 blijft weg",
    bestandsBasis(), "ADV-2026-001");
  cachedStub("#advisory-versie").value = "1.0";
  delete sandbox.window;
  cachedStub("#advisory-ref").value = "";

  // --- 23. Geschiedenis: eigen naam per regel (uitbreidingsronde) ----------
  // De dropdown liet alleen een tijdstempel + advisorynummer zien; een eigen
  // naam ("Testomgeving maart") maakt terugvinden makkelijker. De notatie is
  // een aparte functie (geschiedenisOptieTekst), want de DOM-stub bewaart
  // geen kindopties en kan de dropdown dus niet uitlezen.
  setAdvisories([cvePatch("CVE-2026-1", "nginx", "1.31.9")]);
  setLastMarkdown("label-tekst");
  historyPush();
  const labelItem = historyRead()[0];
  check("eigen naam: nieuwe regels zijn standaard naamloos, notatie blijft oud",
    [labelItem.naam, geschiedenisOptieTekst(labelItem)],
    [undefined, `${labelItem.label} \u2014 CVE-2026-1`]);
  check("eigen naam: notatie zet de naam vóór de tijdstempel (tijd blijft staan)",
    geschiedenisOptieTekst({ label: "22 nov 13:34", cves: ["CVE-1"], naam: "Testomgeving maart" }),
    "Testomgeving maart \u00b7 22 nov 13:34 \u2014 CVE-1");
  check("eigen naam: handmatige markering blijft achter de tijdstempel",
    geschiedenisOptieTekst({ label: "L", cves: ["CVE-1"], naam: "X", manual: true }),
    "X \u00b7 L \u2014 CVE-1 (handmatig)");
  const hernoemd = historyRename(labelItem.key, "  Testomgeving   maart  ");
  check("eigen naam: spaties gecolapst en in de geschiedenis-JSON gezet",
    [hernoemd, historyRead()[0].naam], ["Testomgeving maart", "Testomgeving maart"]);
  check("eigen naam: dropdownregel toont naam en tijdstempel",
    geschiedenisOptieTekst(historyRead()[0]),
    `Testomgeving maart \u00b7 ${labelItem.label} \u2014 CVE-2026-1`);
  check("eigen naam: afgekapt op 60 tekens (maxlength van het veld)",
    historyRename(labelItem.key, "A".repeat(80)).length, 60);
  check("eigen naam: lege invoer maakt de regel weer naamloos",
    [historyRename(labelItem.key, "   "), historyRead()[0].naam], ["", undefined]);
  check("eigen naam: onbekende sleutel (intussen gewist) levert null op",
    historyRename("er-gaat-iets-weg", "x"), null);
  historyRename(labelItem.key, "Herstelnaam");
  statusWrites.length = 0;
  historyRestore(labelItem.key);
  check("eigen naam: de herstelmelding noemt de naam vóór het tijdstempel",
    statusWrites[statusWrites.length - 1].includes("(Herstelnaam, "), true);
  setAdvisories([]);
  // Bedrading en vormgeving: veld in de HTML (met label en maxlength), eigen
  // breedte in de CSS, en de koppeling aan de selectie in app.js.
  check("eigen naam: labelveld in index.html met aria-label, maxlength en disabled",
    [/id="hist-label"[^>]*maxlength="60"/.test(htmlSrc),
     /aria-label="Eigen naam voor de geselecteerde geschiedenisregel"/.test(htmlSrc),
     /id="hist-label"[^>]*disabled/.test(htmlSrc)], [true, true, true]);
  check("eigen naam: eigen breedte en gedempte staat in style.css",
    [/\.hist-label-input\s*\{[^}]*min-width:\s*12rem/.test(cssSrc),
     /\.hist-label-input:disabled/.test(cssSrc)], [true, true]);
  check("eigen naam: veld is gekoppeld aan de selectie (change + sync in renderHistory)",
    /histLabelInput\.addEventListener\("change"/.test(src) &&
    /histLabelInput\.value = geselecteerd && geselecteerd\.naam/.test(src) &&
    /histLabelInput\.disabled = !list\.length/.test(src), true);

  // --- 24. Stroomschema-afbidding (uitbreidingsronde) ---------------------
  // Optioneel afbeeldingsveld onder de Handelingsperspectieven: een kaal
  // URL'tje krijgt markdown-notatie, een volledig blok blijft zoals het is,
  // en de preview toont een echte <img> (de renderer kende geen
  // afbeeldingssyntaxis en zou er "!<a>" van hebben gemaakt).
  setAdvisories([cvePatch("CVE-2026-1", "nginx", "1.31.9")]);
  check("stroomschema: leeg veld laat de output ongewijzigd",
    [buildMarkdown().includes("Stroomschema"), buildMarkdown().includes("## Technische Details")],
    [false, true]);
  cachedStub("#stroomschema").value = "https://x.nl/stroom.png";
  const mdStroom = buildMarkdown();
  check("stroomschema: kale URL krijgt afbeeldingsnotatie tussen adviezen en Technische Details",
    [mdStroom.includes("![Stroomschema](https://x.nl/stroom.png)"),
     mdStroom.indexOf("## Handelingsperspectieven & Adviezen") < mdStroom.indexOf("![Stroomschema]("),
     mdStroom.indexOf("![Stroomschema](") < mdStroom.indexOf("## Technische Details")],
    [true, true, true]);
  cachedStub("#stroomschema").value = "![Proces](https://x.nl/p.png)";
  check("stroomschema: volledige notatie blijft onveranderd",
    buildMarkdown().includes("![Proces](https://x.nl/p.png)"), true);
  const imgHtml = mdToHtml("![Stroomschema](https://x.nl/a.png)");
  // Fix 6: de renderer geeft afbeeldingen loading="lazy" en
  // referrerpolicy="no-referrer" mee (check op de volledige tag).
  check("stroomschema: preview toont <img> met alt, lazy-load en referrerpolicy, geen los uitroepteken",
    [imgHtml.includes('<img src="https://x.nl/a.png" alt="Stroomschema" loading="lazy" referrerpolicy="no-referrer">'),
     imgHtml.includes("!<a")],
    [true, false]);
  check("stroomschema: markdown-koppeling blijft een ankertekst (regressie)",
    mdToHtml("[klik](https://x.nl/a)").includes('<a href="https://x.nl/a" target="_blank" rel="noopener noreferrer">klik</a>'), true);
  check("stroomschema: tekstexport-route zet 'bijschrift: url' als regel",
    pdfRegels("![Stroomschema](https://x.nl/a.png)")[0],
    { tekst: "Stroomschema: https://x.nl/a.png", stijl: "tekst" });
  check("stroomschema: veld reist mee in het geschiednissnapshot",
    captureFields().stroomschema, "![Proces](https://x.nl/p.png)");
  check("stroomschema: veld met label in index.html",
    /for="stroomschema"/.test(htmlSrc) && /id="stroomschema"/.test(htmlSrc), true);
  check("stroomschema: max-width in preview-CSS en print-CSS",
    [/\.preview img\s*\{[^}]*max-width:\s*100%/.test(cssSrc),
     /img \{ max-width: 100%; \}/.test(src)], [true, true]);
  check("stroomschema: buildMarkdown bouwt de regel voorwaardelijk in",
    /const stroomRegel = stroomRegelTekst\(\)/.test(src) && /stroomRegel \?/.test(src), true);
  cachedStub("#stroomschema").value = "";
  setAdvisories([]);

  // --- 25. html2canvas: PDF "met opmaak" (tweede externe bron) ------------
  // De layoutloop van exportPdfMetOpmaak (verborgen kopie van de preview,
  // repen per A4-pagina, kop/paginanummer, bestandsnaam) draait tegen een
  // namaak-canvas en de namaak-jsPDF uit sectie 22; de echte CDN en het
  // echte tekenwerk blijven buiten de test. Beide terugvallen (CDN ontbreekt,
  // tekenen faalt) moeten op de printdialoog uitkomen.
  // addImage noteert ook de hoogte in mm: de raster-tests controleren op
  // die hoogtes of de repen echt per A4-pagina snijden en of de
  // weeskopbescherming een reep verkort.
  FakeJsPdf.prototype.addImage = function (url, fmt, x, y, breedte, hoog) { this.pages[this._i].push({ img: url, hoog }); };
  check("html2canvasKlaar: false zonder window.html2canvas", html2canvasKlaar(), false);
  setLastMarkdown("h2c-tekst");
  statusWrites.length = 0;
  // Stub-hygiëne: de gecachete stub-cache kent
  // één #advisory-preview die eerdere secties met inhoud hebben achtergelaten
  // (de generate-runs lieten er uitvoer in staan). De terugval mocht niet
  // van die restwaarde leven: een expliciet gezette inhoud vóór de aanroep
  // plus een opgenomen iframe-schrijfwerk maakt de check inhoudsonafhankelijk.
  const oorsprCreateH2c = sandbox.document.createElement;
  let iframeH2c = null;
  const geschrevenH2c = [];
  sandbox.document.createElement = (tag) => {
    const el = oorsprCreateH2c(tag);
    if (tag === "iframe") { iframeH2c = el; el.contentWindow.document.write = (s) => geschrevenH2c.push(String(s)); }
    return el;
  };
  cachedStub("#advisory-preview").innerHTML = "<p>ACTUELE-PREVIEW</p>";
  await exportPdfMetOpmaak(); // nog geen namaak-window: terugvalpad
  check("html2canvas: zonder CDN-bibliotheken meldt de knop de terugval én opent de printdialoog",
    [statusWrites.some((w) => w.includes("html2canvas en/of jsPDF niet geladen")),
     statusWrites[statusWrites.length - 1].includes("Printdialoog geopend")], [true, true]);
  check("html2canvas: de terugval-printdialoog gebruikt de actuele preview-inhoud (geen stub-restwaarde)",
    [iframeH2c !== null, geschrevenH2c.some((s) => s.includes("<p>ACTUELE-PREVIEW</p>"))], [true, true]);
  sandbox.document.createElement = oorsprCreateH2c; // wrapper van de fallbackcheck eraf
  let h2cElement = null;
  sandbox.window = {
    html2canvas: async (el) => { h2cElement = el; return { width: 1316, height: 2632 }; },
    jspdf: { jsPDF: FakeJsPdf },
  };
  cachedStub("#advisory-ref").value = "ADV-2026-001";
  cachedStub("#advisory-preview").innerHTML = "<p>PROEFPREVIEW</p>";
  statusWrites.length = 0;
  await exportPdfMetOpmaak();
  check("html2canvas: verborgen kopie op vaste breedte met preview-klasse en -inhoud",
    [String(h2cElement.style.cssText).includes("658px"),
     h2cElement.children[0].className, h2cElement.children[0].innerHTML],
    [true, "preview", "<p>PROEFPREVIEW</p>"]);
  const pgH = laatsteDoc.pages;
  // NB: canvas 2632 px, grens 1928 px — met de blokknip uit sectie 46 zou
  // de eerste reep op een blokonderkant kunnen eindigen, maar deze kaale
  // namaak-canvas heeft geen blokken (lege querySelectorAll van de stub):
  // de knip blijft hier dus op de ruwe paginagrens staan.
  check("html2canvas: raster per A4-pagina (twee repen JPEG op twee pagina's)",
    [pgH.length, pgH.map((p) => p.some((d) => d.img === "data:reep"))], [2, [true, true]]);
  check("html2canvas: lopende kop en paginanummer op elke pagina",
    pgH.map((p) => [p.some((d) => d.t === "ADV-2026-001"),
      p.some((d) => d.t === "1 / 2" || d.t === "2 / 2")]),
    [[true, true], [true, true]]);
  check("html2canvas: bestandsnaam -opmaak.pdf en downloadmelding met rasterhinweis",
    [laatsteDoc._naam, statusWrites[statusWrites.length - 1].includes("PDF met opmaak gedownload")],
    ["ADV-2026-001-opmaak.pdf", true]);
  let h2cFailEl = null;
  sandbox.window.html2canvas = async (el) => { h2cFailEl = el; throw new Error("tekenen mislukt"); };
  statusWrites.length = 0;
  // Verwachte console-error van het terugvalpad (mislukte tekening): vm-
  // console tijdelijk afzetten; de testoutput zelf loopt via de buitenste console.
  const origConsole25 = sandbox.console;
  sandbox.console = { log: noop, warn: noop, error: noop };
  await exportPdfMetOpmaak();
  sandbox.console = origConsole25;
  check("html2canvas: mislukte tekening meldt de terugval en opent de printdialoog",
    [statusWrites.some((w) => w.includes("html2canvas-export mislukt; printdialoog als terugval")),
     statusWrites[statusWrites.length - 1].includes("Printdialoog geopend")], [true, true]);
  check("html2canvas: ook bij een mislukte tekening ruimt de finally de verborgen kopie op",
    h2cFailEl && h2cFailEl.removed, true);
  delete sandbox.window;
  // De knop gaat tijdens het tekenen op slot: dubbelklikken gaf anders twee
  // downloads naast elkaar. De namaak-canvas laat het tekenwerk 5 ms duren.
  sandbox.window = {
    html2canvas: async () => { await new Promise((r) => setTimeout(r, 5)); return { width: 1316, height: 1000 }; },
    jspdf: { jsPDF: FakeJsPdf },
  };
  const knopH = cachedStub("#pdf-opmaak");
  const runH = knopH.listeners.click[0]();
  const tijdens = knopH.disabled;
  await runH;
  check("html2canvas: knop staat tijdens de run op slot en herstelt daarna",
    [tijdens, knopH.disabled], [true, false]);
  delete sandbox.window;

  // --- 25c. Canvaslimiet: te hoge preview valt terug met eigen melding ---
  // Eén canvas mag in Chrome niet boven 16.384 px komen; daarboven levert
  // html2canvas geen fout maar een lege of afgekapte foto, en dan was de PDF
  // stilzwijgend onvolledig. De route verlaagt eerst de schaal als de
  // gemeten hoogte dat toelaat en valt na het tekenen alsnog terug op de
  // printdialoog (met eigen melding) als de foto zelf te groot blijkt.
  sandbox.window = {
    html2canvas: async () => ({ width: 1316, height: 17000 }), // ruim boven de grens
    jspdf: { jsPDF: FakeJsPdf },
  };
  statusWrites.length = 0;
  sandbox.console = { log: noop, warn: noop, error: noop }; // verwachte console-error
  await exportPdfMetOpmaak();
  sandbox.console = origConsole25;
  check("canvaslimiet: een te hoge foto geeft de eigen melding en de printdialoog als terugval",
    [statusWrites.some((w) => w.includes("te lang voor één canvasfoto")),
     statusWrites[statusWrites.length - 1].includes("Printdialoog geopend")], [true, true]);
  check("canvaslimiet: grens als constante en de schaal zakt mee met de gemeten hoogte",
    [/const MAX_CANVAS_PX = 16000;/.test(src),
     /schaal = Math\.max\(1, Math\.floor\(MAX_CANVAS_PX \/ gemetenHoogte\)\)/.test(src),
     /e\.teHoog/.test(src)], [true, true, true]);
  delete sandbox.window;
  cachedStub("#advisory-ref").value = "";
  cachedStub("#advisory-preview").innerHTML = ""; // stub-hygiëne: gedeelde stub leeg achterlaten
  // Bedrading en toeleveringsketen: CDN-tag met async/SRI, knop in HTML en
  // app.js, en de knop wordt na genereren/herstel uit disabled gehaald.
  const h2cTag = htmlSrc.match(/<script[^>]*html2canvas[^>]*>/)[0];
  // sha256 of sha512: jsDelivr publiceert sha256 voor zijn bestanden, cdnjs
  // sha512. Beide zijn geldige SRI-waarden; de check borgt dát er een hash
  // staat, niet welke bitssterkte de CDN toevallig aanlevert.
  check("html2canvas: CDN-tag async en SRI-gepind (integrity sha256/512 + crossorigin)",
    [/\basync\b/.test(h2cTag), /integrity="sha(256|384|512)-[A-Za-z0-9+/=]{40,}"/.test(h2cTag),
     /crossorigin="anonymous"/.test(h2cTag)], [true, true, true]);
  check("html2canvas: knopbedrading in HTML en app.js (incl. inschakelen na generatie)",
    [/id="pdf-opmaak"/.test(htmlSrc),
     /if \(pdfOpmaakBtn\) pdfOpmaakBtn\.disabled = false/.test(src),
     /await exportPdfMetOpmaak\(\)/.test(src)], [true, true, true]);
  // jsPDF v4 kent géén optie "useFileSaveAs" (type-definitie 4.x: alleen
  // orientation/unit/format/compress/precision/filters/userUnit/encryption/
  // putOnlyUsedFonts/hotfixes/floatPrecision); een onbekende optie werd
  // stil genegeerd en suggeerde een niet-bestaande Firefox-fix. Deze check
  // bakt de beide constructors op hun kale opties.
  const ctorsJsPdf = src.match(/new jsPDF\(\{[^)]*\}\)/g) || [];
  check("jsPDF: beide constructors geven alleen bestaande opties mee (geen useFileSaveAs)",
    [ctorsJsPdf.length, ctorsJsPdf.every((c) => !c.includes("useFileSaveAs"))], [2, true]);

  // --- 25b. Weeskopbescherming op de repengrens -------------------------
  // De raster-snijder kende de bescherming niet die de tekstexport en de
  // printdialoog al hadden: een kop vlak boven de repengrens kon eenzaam
  // onderaan een pagina eindigen. De namaak-html2canvas zet daarvoor een
  // querySelectorAll op het kopie-element; de koppositie komt uit de
  // offsetTop van de kopie zelf. Verwachtingen (canvas 1316×2632 px, breedte
  // 174 mm): mmPerPx = 174/1316, pxPerPagina = 1928, grens = 1928 px,
  // KOP_HOUD = 14 mm = 106 px. Een kop op offsetTop 1300 px (×2 = 2600 px)
  // valt dus 670 px vóór de grens en wordt NIET verzet; een kop op
  // offsetTop 960 px (×2 = 1920 px) valt 8 px vóór de grens en wél.
  // (Sinds de blokknip uit sectie 46 doorlopen deze stubs — zonder
  // offsetHeight tellen hun blokken als nul hoog — dezelfde uitkomst: de
  // verwachte repen zijn byte-voor-byte dezelfde gebleven.)
  const mmPerPxH2c = 174 / 1316;
  const op = (px) => px * mmPerPxH2c; // pixels → mm op papier
  const nabij = (a, b) => Math.abs(a - b) < 0.01;
  const hoogtesVan = (pg) => pg.map((p) => (p.find((d) => d.img) || {}).hoog);
  const mkKopCanvas = (kopOffsetTops, hoogtePx = 2632) => async (el) => {
    el.children[0].querySelectorAll = () => kopOffsetTops.map((t) => ({ offsetTop: t }));
    return { width: 1316, height: hoogtePx };
  };
  sandbox.window = { jspdf: { jsPDF: FakeJsPdf }, html2canvas: mkKopCanvas([1300]) }; // kop ver van de grens
  setLastMarkdown("kopproef-1");
  await exportPdfMetOpmaak();
  const hoogtesK = hoogtesVan(laatsteDoc.pages);
  check("raster: een kop ver van de repengrens blijft staan (volle eerste reep, rest als tweede)",
    [laatsteDoc.pages.length, nabij(hoogtesK[0], op(1928)), nabij(hoogtesK[1], op(704))], [2, true, true]);
  sandbox.window.html2canvas = mkKopCanvas([960]); // kop op 1920 px: 8 px vóór de grens van 1928
  setLastMarkdown("kopproef-2");
  await exportPdfMetOpmaak();
  const hoogtesL = hoogtesVan(laatsteDoc.pages);
  check("raster: een kop vlak boven de repengrens schuift door (eerste reep wordt korter)",
    [laatsteDoc.pages.length, nabij(hoogtesL[0], op(1920)), nabij(hoogtesL[1], op(712))], [2, true, true]);
  check("raster: de verkorte reep geeft geen beeldverlies (som van repen = canvashoogte)",
    nabij(hoogtesL.reduce((a, h) => a + h, 0), op(2632)), true);
  sandbox.window.html2canvas = mkKopCanvas([150, 160, 1500], 1000); // koppen vlak bij elkaar, canvas past op één pagina
  setLastMarkdown("kopproef-3");
  await exportPdfMetOpmaak();
  const hoogtesN = hoogtesVan(laatsteDoc.pages);
  check("raster: de laatste reep krijgt geen kopbescherming (één reep, geen eindeloos snijden)",
    [laatsteDoc.pages.length, nabij(hoogtesN[0], op(1000))], [1, true]);
  delete sandbox.window;

  // --- 35. Plaatjeswacht vóór de raster-PDF (kopposities na definitieve layout) ----------
  // De fix: een stroomschemabeeld in de verborgen kopie laadt daar off-
  // screen vaak niet vanzelf en heeft tijdens het laden hoogte 0. html2-
  // canvas tekent het beeld wél (eigen imagelader), maar de kopposities
  // werden vóór de fix gemeten terwijl het beeld nog geen hoogte had — de
  // repen sneden dan op de verkeerde plekken. Nu: eager zetten en wachten
  // met dezelfde helper als de printdialoog, vóór het tekenen én meten.
  {
    const oorspronkelijkeCreate = sandbox.document.createElement;
    let kopie = null;
    let nepImgs = [];
    let nepKoppen = [];
    // De kopie-stub krijgt twee gescheiden querySelectorAll-vragen: de
    // plaatjeszoek (lijst met namaak-img's) en de matenlijst voor de kop-
    // en blokmeting (offsetTop-objecten zónder addEventListener, zoals de
    // helper al filtreert).
    sandbox.document.createElement = (tag) => {
      const el = oorspronkelijkeCreate(tag);
      if (tag === "div") {
        el.appendChild = function (c) { this.children.push(c); kopie = c; c.querySelectorAll = (s) => (s === "img" ? nepImgs : nepKoppen); };
        el.remove = () => { el.removed = true; };
      }
      return el;
    };
    const downloads35 = [];
    class FakeJsPdf35 {
      constructor() { this.page = 1; }
      addPage() { this.page += 1; }
      getNumberOfPages() { return this.page; }
      setPage() { } setFont() { } setFontSize() { } setTextColor() { }
      addImage() { this.beeld = (this.beeld || 0) + 1; }
      text() { } save(naam) { downloads35.push(naam); }
    }
    const img35 = {
      complete: false, loading: "lazy", listeners: {},
      addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
    };
    nepImgs = [img35];
    nepKoppen = [{ offsetTop: 100 }];
    let eagerBijTeken = null;
    sandbox.window = {
      jspdf: { jsPDF: FakeJsPdf35 },
      html2canvas: async () => { eagerBijTeken = img35.loading; return { width: 1316, height: 1000 }; },
    };
    setLastMarkdown("# Kop\n\ntekst\n");
    cachedStub("#advisory-preview").innerHTML = '<p><img src="https://x.nl/p.png" alt="Stroom" loading="lazy"></p>';
    cachedStub("#advisory-ref").value = "PLAATJE-1";
    const wachten35 = exportPdfMetOpmaak();
    await new Promise((r) => setTimeout(r, 20));
    check("raster: ladend beeld wordt eager gezet en de export wacht (nog geen download)",
      [img35.loading, (img35.listeners.load || []).length, img35.complete, downloads35.length],
      ["eager", 1, false, 0]);
    img35.complete = true;
    (img35.listeners.load || []).forEach((fn) => fn()); // beeld is afgewerkt
    await wachten35;
    check("raster: na de wacht wordt getekend (beeld was eager) en gedownload",
      [eagerBijTeken, downloads35], ["eager", ["PLAATJE-1-opmaak.pdf"]]);
    check("helper: gedeelde wachtOpPlaatjes met cap van 3 s, printdialoog én raster gebruiken hem",
      [/function wachtOpPlaatjes\(wortel, capMs = 3000\)/.test(src),
       /wachtOpPlaatjes\(doc\)/.test(src), /await wachtOpPlaatjes\(binnen\)/.test(src)],
      [true, true, true]);
    sandbox.document.createElement = oorspronkelijkeCreate;
    cachedStub("#advisory-ref").value = "";
    cachedStub("#advisory-preview").innerHTML = "";
  }

  // --- 46. Blokknip op de repengrens (printtest 28.11.2026) ---------------
  // De printtest liet zien dat de vaste repenknip dwars door een regel kon
  // gaan: een halve regel onder de ene en de andere halve boven de volgende
  // pagina (een lange distributeurslijn was de aanleiding). De knip zoekt
  // nu het laatste blok dat vóór de paginagrens eindigt en knipt op diens
  // onderkant; het blokkerende blok gaat volledig mee naar de volgende
  // pagina. Twee randgevallen: een knippunt ver boven de grens mag geen
  // halflege pagina opleveren (ondergrens halve pagina, dan blijft de ruwe
  // knip staan), en koppen staan bewust niet in de blokkenlijst, zodat de
  // knip nooit ná een kop valt (oud weeskopgedrag, nu als bijproduct).
  // Dynamisch getest met blokken die offsetTop/offsetHeight meekrijgen;
  // verwachtingen in canvas-pixels (schaal ×2): grens 1928 px, ondergrens
  // 964 px, knipmarge 1 px zoals de oude kopsnede die kende.
  {
    const mkBlokCanvas = (blokken, hoogtePx = 2632) => async (el) => {
      el.children[0].querySelectorAll = () =>
        blokken.map((b) => ({ offsetTop: b.top, offsetHeight: b.h }));
      return { width: 1316, height: hoogtePx };
    };
    // (a) een blok over de grens schuift volledig door: blok 1 eindigt op
    //     1700 px, blok 2 (1720-1960) snijdt de grens van 1928 → eerste
    //     reep 1699 px (blokonderkant min de oude 1-px-knipmarge) in plaats
    //     van de ruwe 1928; rest 933 px.
    sandbox.window = { jspdf: { jsPDF: FakeJsPdf }, html2canvas: mkBlokCanvas(
      [{ top: 0, h: 850 }, { top: 860, h: 120 }, { top: 1020, h: 290 }]) };
    setLastMarkdown("blokproef-1");
    await exportPdfMetOpmaak();
    const hoogtesB1 = hoogtesVan(laatsteDoc.pages);
    check("blokknip: een blok over de repengrens schuift volledig naar de volgende pagina (knip op blokonderkant, niet halverwege een regel)",
      [laatsteDoc.pages.length, nabij(hoogtesB1[0], op(1700)), nabij(hoogtesB1[1], op(932))], [2, true, true]);
    check("blokknip: geen beeldverlies (som van repen = canvashoogte)",
      nabij(hoogtesB1.reduce((a, h) => a + h, 0), op(2632)), true);
    // (b) het enige veilige knippunt ligt ver boven de grens (blokonderkant
    //     800 px, ondergrens 964 px): dan blijft de ruwe knip staan — door
    //     een enorm blok heen knippen is beter dan een halflege pagina.
    sandbox.window.html2canvas = mkBlokCanvas(
      [{ top: 0, h: 400 }, { top: 410, h: 700 }, { top: 1200, h: 490 }]);
    setLastMarkdown("blokproef-2");
    await exportPdfMetOpmaak();
    const hoogtesB2 = hoogtesVan(laatsteDoc.pages);
    check("blokknip: een knippunt ver onder de grens levert geen halflege pagina op (ondergrens halve pagina, ruwe knip blijft)",
      [laatsteDoc.pages.length, nabij(hoogtesB2[0], op(1928)), nabij(hoogtesB2[1], op(704))], [2, true, true]);
    delete sandbox.window;
    // (c) bedrading: de blokkenlijst komt uit de kopie (koppen bewust erbui-
    //     ten), de ondergrens staat als halve paginahoogte in de snijder en
    //     de oude kopsnede blijft als terugval bestaan.
    check("blokknip: bronbedrading — blokonderkanten uit de kopie, ondergrens halve pagina, kopsnede als terugval",
      [src.includes('querySelectorAll("p, li, blockquote, pre, table, hr")'),
       src.includes("pxPerPagina * 0.5"),
       /let kopSnij = Infinity;/.test(src)],
      [true, true, true]);
    cachedStub("#advisory-preview").innerHTML = ""; // stub-hygiëne
  }

})();

// Eén ouder-test voor dit bestand; zie registreerSuite in harness.js voor de
// TAP-registratie en de ondergrens-borg (vangt wegvallende secties, geen
// groei; secties 21-25b, 35 en 46 zitten daar ruim boven).
registreerSuite("advisory-writer UI-suite (pdf-export)", 40, kantEnKlaar);
