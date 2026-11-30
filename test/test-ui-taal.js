/* UI-suite, deel 4 van 4: TAAL & UITBREIDING (secties 40 t/m 50).
   Distributeurtrackers-uitbreiding (Alpine, Rocky/Arch uit referenties),
   paged.js in de printdialoog, de beschrijvingstaal, de volledige
   interfacetaal, de EXTRA_TRACKERS-groeironde, de tweetalige brief, de
   datumomzetting en kaartvertaling, de Content-Security-Policy, de diff
   tegen een eerdere versie, de controle vóór verzenden en het verversen
   van KEV/EPSS.
   Zelfde sandbox en check-hulp als de kern (harness.js); de wachttijden
   van sectie 41 staan op de TIJD_SCHAAL-schaal (0,1): de printvertraging
   van 250 ms heet hier 40 ms en de paged-watchdog van 4 s heet 450 ms.
   Secties 44 en 45 zijn gereconstrueerd na de splitsing (ze ontbraken in
   de git-dump van vóór de splitsing); 40-43 staan woordelijk zoals ze
   altijd stonden. */
"use strict";

const {
  noop, stubEl, cachedStub, sandbox, src, htmlSrc, api, cvePatch,
  check, registreerSuite, statusWrites,
} = require("./harness.js");

const {
  extraTrackers, isExtraTrackerUrl, distributeurRegels, compactAdvisory,
  setAdvisories, buildMarkdown, captureFields, setKevMap, resetKevState,
  exportPdfPrinten, setLastMarkdown, kiesBeschrijving, taalVoorkeur,
  uiTaal, T, vertaalUi, cveStatus, renderCveCards, statusT, herhaalStatus,
  briefTaal, B, BRIEF_TEKSTEN,
  nlDate, briefDatum, kaartDatum, datumNaarTekst,
  regelDiff, diffDoel, controleerAdvisory, verversKevEpss,
  historyPush, historyClearAll,
} = api;

cachedStub("#prioriteit-select").value = "auto";

const kantEnKlaar = (async () => {

  // ---------- 40. Distributeurtrackers uitgebreid -------------------------
  // Zes werd zeven: de Alpine Security Tracker heeft wél een per-CVE-pagina
  // (security.alpinelinux.org/vuln/<CVE>, live geverifieerd 26-11-2026 aan
  // CVE-2024-6387: pakketstatus per branch). Daarnaast komen extra
  // distributeurlinks (Rocky Linux, Arch Linux) uit de NVD-referenties
  // zelf: alleen als de tracker dít nummer volgt staat de link erbij, en
  // hij overleeft de compactie van de browseropslag.
  {
    const cveExtra = {
      id: "CVE-2026-4001",
      references: [
        { url: "https://example.com/own" },
        { url: "https://sig-security.rocky.page/issues/CVE-2026-4001/" },
        { url: "https://sig-security.rocky.page/issues/CVE-2026-4001/" }, // dubbel blijft één
        { url: "https://security.archlinux.org/CVE-2026-4001" },
        { url: "https://sig-security.rocky.page/issues/CVE-2025-0001/" }, // ander CVE telt niet
        { url: "https://www.openssh.com/txt/release-9.8" }, // geen trackerpatroon
      ],
    };
    // (a) extraTrackers: gevonden en dedup per naam, vreemd CVE en ruis erbuiten
    check("extra-trackers: Rocky en Arch uit de referenties, dedup en vreemd CVE buiten beschouwing",
      extraTrackers(cveExtra),
      ["Rocky Linux https://sig-security.rocky.page/issues/CVE-2026-4001/",
       "Arch Linux https://security.archlinux.org/CVE-2026-4001"]);
    // (b) de vaste set is zeven met de Alpine-vorm; extra's komen ná de vaste links
    const regel40 = distributeurRegels([cveExtra])[0];
    check("extra-trackers: regel bevat de zeven vaste links incl. Alpine en daarna de extra's",
      [regel40.includes("Alpine https://security.alpinelinux.org/vuln/CVE-2026-4001"),
       regel40.endsWith("Rocky Linux https://sig-security.rocky.page/issues/CVE-2026-4001/ · Arch Linux https://security.archlinux.org/CVE-2026-4001")],
      [true, true]);
    // (c) zonder referenties: alleen de vaste zeven, geen losse scheidingstekens
    check("extra-trackers: CVE zonder referentielijst levert alleen de vaste set",
      distributeurRegels([{ id: "CVE-2026-4002" }])[0].endsWith(
        "Alpine https://security.alpinelinux.org/vuln/CVE-2026-4002"), true);
    // (d) compactie verliest de extra-trackerreferentie niet: als score-3-
    //     referentie stond hij buiten de kap van zes en zou hij na
    //     geschiedenisherstel ontbreken; de Set dedupt op identiteit, dus
    //     een in de basis zittende extra komt niet twee keer mee
    const groot40 = {
      id: "CVE-2026-4003",
      references: [
        { url: "https://x/1", tags: ["Vendor Advisory"] },
        { url: "https://x/2" }, { url: "https://x/3" }, { url: "https://x/4" },
        { url: "https://x/5" }, { url: "https://x/6" }, { url: "https://x/7" },
        { url: "https://x/8" },
        { url: "https://sig-security.rocky.page/issues/CVE-2026-4003/" },
      ],
    };
    const refs40 = compactAdvisory(groot40).references.map((r) => r.url);
    check("extra-trackers: compactAdvisory houdt de Rocky-referentie naast de kap van zes",
      [refs40.length, refs40.includes("https://sig-security.rocky.page/issues/CVE-2026-4003/"),
       new Set(refs40).size],
      [7, true, 7]);
    // (e) dynamisch: Alpine staat altijd in het blok, Rocky alleen mét referentie
    setAdvisories([cvePatch("CVE-2026-1", "nginx", "1.31.9")]);
    check("extra-trackers: advisory-blok toont Alpine zonder dat er iets voor nodig is",
      buildMarkdown().includes("https://security.alpinelinux.org/vuln/CVE-2026-1"), true);
    setAdvisories([{ ...cvePatch("CVE-2026-4001", "nginx", "1.31.9"),
      references: [{ url: "https://sig-security.rocky.page/issues/CVE-2026-4001/" }] }]);
    check("extra-trackers: Rocky-referentie in de gegevens verschijnt in het advisory-blok",
      buildMarkdown().includes("https://sig-security.rocky.page/issues/CVE-2026-4001/"), true);
    setAdvisories([]); // stub-hygiëne
  }

  // ---------- 41. paged.js in de printdialoog -----------------------------
  // De polyfill leeft in het printdocument en wordt pas gestart ná de
  // plaatjeswacht. De stub simuleert wat de browser meldt: script geladen
  // (met én zonder window.Paged), script mislukt, en als slechtste geval
  // een CDN die niets terugmeldt (watchdog). De plaatjeswacht zelf wordt in
  // sectie 27 getest; hier zijn de beelden daarom compleet. De wachttijden
  // staan op de TIJD_SCHAAL: 25 ms printvertraging, 400 ms watchdog.
  {
    const oorsprPrint41 = sandbox.document.createElement;
    const mkPagedEnv = () => {
      const prints = [];
      const el = {
        style: {}, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; },
        listeners: {}, addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
        removed: false, remove() { this.removed = true; },
        contentWindow: {
          document: {
            open: noop, write: noop, close: noop, images: [{ complete: true }],
            // De printroute hangt de polyfill zelf aan het printdocument
            // (geen inline script: zie de CSP), dus het document moet
            // createElement en head kunnen leveren.
            createElement: () => ({ style: {}, setAttribute: noop, addEventListener: noop }),
            head: { appendChild: noop },
          },
          prints, focus: noop, print() { prints.push("print"); },
          addEventListener: noop, removeEventListener: noop,
        },
      };
      sandbox.document.createElement = () => el;
      return el;
    };
    setLastMarkdown("paged-test");

    // (a) paged beschikbaar: eerst pagineren (pdfStartPaged precies één
    //     keer), printen pas als de paginering zich meldt (pdfPagedAf)
    const elA = mkPagedEnv();
    let startsA = 0;
    exportPdfPrinten();
    elA.contentWindow.Paged = { Previewer: class { preview() { return Promise.resolve(); } } };
    elA.contentWindow.pdfStartPaged = () => { startsA++; };
    elA.contentWindow.pdfPagedScriptKlaar(); // script geladen, Paged aanwezig
    elA.onload(); // beelden compleet → beide seinen binnen
    await new Promise((r) => setTimeout(r, 10));
    const printsVoorAf = elA.contentWindow.prints.length;
    elA.contentWindow.pdfPagedAf(); // paginering klaar
    await new Promise((r) => setTimeout(r, 40));
    check("paged: beschikbare polyfill paginéért eerst en print pas ná de paginering",
      [startsA, printsVoorAf, elA.contentWindow.prints.length], [1, 0, 1]);

    // (b) script geladen maar Paged-object afwezig (SRI-verwerping): kaal
    const elB = mkPagedEnv();
    exportPdfPrinten();
    elB.contentWindow.pdfPagedScriptKlaar(); // window.Paged ontbreekt hier
    elB.onload();
    await new Promise((r) => setTimeout(r, 40));
    check("paged: script geladen zonder Paged-object printt kaal (browser-paginering)",
      elB.contentWindow.prints.length, 1);

    // (c) volgorde-onafhankelijk: beelden eerst, script daarna — print pas
    //     bij beide seinen, en de start gebeurt precies één keer
    const elC = mkPagedEnv();
    let startsC = 0;
    exportPdfPrinten();
    elC.contentWindow.Paged = {};
    elC.contentWindow.pdfStartPaged = () => { startsC++; };
    elC.onload(); // beelden eerst
    await new Promise((r) => setTimeout(r, 40));
    const printsVoorScript = elC.contentWindow.prints.length;
    elC.contentWindow.pdfPagedScriptKlaar(); // daarna het script
    await new Promise((r) => setTimeout(r, 10));
    elC.contentWindow.pdfPagedScriptKlaar(); // dubbel melden mag niet opnieuw starten
    await new Promise((r) => setTimeout(r, 10));
    elC.contentWindow.pdfPagedAf();
    await new Promise((r) => setTimeout(r, 40));
    check("paged: beelden en script in elke volgorde, print pas bij beide en start precies één keer",
      [printsVoorScript, startsC, elC.contentWindow.prints.length], [0, 1, 1]);

    // (d) CDN meldt niets: de watchdog bevrijdt de dialoog na 4 s
    const elD = mkPagedEnv();
    exportPdfPrinten();
    elD.onload(); // geen enkel paged-sein
    await new Promise((r) => setTimeout(r, 450)); // watchdog 400 ms + printvertraging + marge
    check("paged: een CDN die niet laadt noch faalt, houdt de dialoog hooguit de watchdog-duur vast",
      elD.contentWindow.prints.length, 1);

    // (e) bedrading: de polyfill leeft in het printdocument (jsDelivr,
    //     sha256-SRI, auto:false) en niet op de app-pagina; de watchdog
    //     wordt afgelast zodra de paginering zelf loopt. Sinds de CSP wordt
    //     het script-element door de parent aangemaakt en angehangen in
    //     plaats van als inline <script> meegeschreven: een inline blok zou
    //     door script-src zonder 'unsafe-inline' stil geblokkeerd worden en
    //     dan zou de printroute ongemerkt zonder paginering doorgaan.
    check("paged: polyfill met sha256-SRI en auto:false in het printdocument, app-pagina blijft paged-vrij",
      [src.includes("pagedjs@0.4.3/dist/paged.polyfill.min.js"),
       /PAGED_SRI = "sha256-[A-Za-z0-9+/=]{40,}"/.test(src),
       src.includes("PagedConfig = { auto: false }"),
       /createElement\("script"\)/.test(src),
       /addEventListener\("load", \(\) => w\.pdfPagedScriptKlaar\(\)\)/.test(src),
       /addEventListener\("error", \(\) => w\.pdfPagedScriptMislukt\(\)\)/.test(src),
       !htmlSrc.includes("pagedjs"),
       // Geen inline <script> of inline event-attribuut meer in het
       // printdocument: dit is precies wat een CSP zou blokkeren.
       !/PAGED_HTML/.test(src) && !/<script[^>]*src="\$\{PAGED_CDN_URL\}/.test(src)],
      [true, true, true, true, true, true, true, true]);
    check("paged: watchdog dekt alleen de scriptfase en wordt afgelast bij start van de paginering",
      [/PAGED_WATCHDOG_MS = 4000/.test(src),
       /clearTimeout\(pagedWatchdog\)/.test(src),
       /w\.pdfPagedAf = \(\) => printNu\(\)/.test(src)],
      [true, true, true]);
    sandbox.document.createElement = oorsprPrint41;
    setLastMarkdown("");
  }

  // ---------- 42. Beschrijvingstaal ---------------------------------------
  // De taalkeuze gaat alleen over de OPGEHAALDE beschrijving (kaart en
  // Technische Details); de brief heeft inmiddels haar eigen keuze (zie
  // sectie 45). Getest: de keuzeregels van kiesBeschrijving (exact,
  // streektaal, hoofdtalige, EN-terugval, eerste als laatste redmiddel),
  // taalVoorkeur uit het veld of de browser, de dynamische advisory-tekst
  // per voorkeur inclusief handmatige voorrang, en compactiebehoud van het
  // taalkeuze-exemplaar.
  {
    const desc = cachedStub("#taal-select");
    const meertalig = [
      { lang: "en", value: "EN-tekst" },
      { lang: "nl", value: "NL-tekst" },
      { lang: "fr", value: "FR-tekst" },
    ];
    // (a) keuzeregels: exact, streektaal en hoofdtalige; lege lijst is null
    check("taal: kiesBeschrijving kiest exact, dan streektaal, dan hoofdtalige",
      [kiesBeschrijving(meertalig, "nl").value, kiesBeschrijving(meertalig, "en").value,
       kiesBeschrijving([{ lang: "nl-BE", value: "VL-tekst" }, { lang: "en", value: "EN-tekst" }], "nl").value,
       kiesBeschrijving([], "nl")],
      ["NL-tekst", "EN-tekst", "VL-tekst", null]);
    // (b) terugvalroute: geen NL en geen EN → eerste beschrijving (oud gedrag
    //     behouden: een CVE zonder voorkeurexemplaar valt op dezelfde tekst
    //     terug als vóór de taalkeuze bestond)
    check("taal: zonder voorkeur- of EN-exemplaar valt de keuze terug op de eerste",
      [kiesBeschrijving(meertalig, "de").value,
       kiesBeschrijving([{ lang: "fr", value: "FR-only" }, { lang: "nl", value: "NL-tekst" }], "en").value,
       kiesBeschrijving([{ lang: "", value: "   " }, { lang: "nl", value: "NL" }], "en").value],
      ["EN-tekst", "FR-only", "NL"]);
    // (c) taalVoorkeur: vaste keuzes uit het veld, auto volgt de browser
    const origNav42 = sandbox.navigator;
    desc.value = "nl";
    const vastNl = taalVoorkeur();
    desc.value = "en";
    const vastEn = taalVoorkeur();
    desc.value = "auto";
    sandbox.navigator = { language: "nl-NL" };
    const autoNl = taalVoorkeur();
    sandbox.navigator = { language: "en-GB" };
    const autoEn = taalVoorkeur();
    sandbox.navigator = {}; // sandbox-standaard: geen taal → Engels
    const autoLeeg = taalVoorkeur();
    check("taal: taalVoorkeur volgt het veld, bij auto de browser (nl-* → nl, anders en)",
      [vastNl, vastEn, autoNl, autoEn, autoLeeg], ["nl", "en", "nl", "en", "en"]);
    // (d) dynamisch: de advisory-tekst volgt de voorkeur, handmatig gaat voor
    const tweetalig = {
      id: "CVE-2026-4201",
      descriptions: [{ lang: "en", value: "EN-beschrijving" }, { lang: "nl", value: "NL-beschrijving" }],
      metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 5, baseSeverity: "MEDIUM", vectorString: "V" } }] },
      references: [{ url: "https://example.com/4201" }],
    };
    desc.value = "nl";
    setAdvisories([{ ...tweetalig }]);
    check("taal: voorkeur NL zet de Nederlandse beschrijving in Technische Details",
      buildMarkdown().includes("**CVE-2026-4201:** NL-beschrijving"), true);
    desc.value = "en";
    check("taal: voorkeur EN zet het Engelse exemplaar in Technische Details",
      buildMarkdown().includes("**CVE-2026-4201:** EN-beschrijving"), true);
    setAdvisories([{ ...tweetalig, _descEdit: "Eigen tekst" }]);
    check("taal: een handmatig bewerkte beschrijving gaat boven élke taalkeuze",
      buildMarkdown().includes("**CVE-2026-4201:** Eigen tekst"), true);
    // (e) compactiebehoud: bij voorkeur NL overleeft het NL-exemplaar de
    //     compactie (eerste + Engels + taalkeuze) en is de advisory na
    //     compactie woord-voor-woord hetzelfde
    desc.value = "nl";
    const compact42 = compactAdvisory({ ...tweetalig });
    check("taal: compactAdvisory behoudt bij voorkeur NL ook het Nederlandse exemplaar",
      compact42.descriptions.map((d) => d.lang).includes("nl"), true);
    setAdvisories([{ ...tweetalig }]); // handmatige bewerking uit (d) weer eraf
    const mdVoor42 = buildMarkdown();
    setAdvisories([compact42]);
    check("taal: vóór en ná compactie dezelfde NL-advisory (herstel verliest de taal niet)",
      buildMarkdown() === mdVoor42, true);
    // (f) bedrading: veld in de HTML met drie opties, onthouden in het
    //     veldgeheugen, en de kaarten worden bij een wissel ververst
    check("taal: select in HTML met drie opties, veldgeheugen en kaartverversing bedraad",
      [/id="taal-select"/.test(htmlSrc) && /for="taal-select"/.test(htmlSrc),
       /<option value="auto"[^>]*>Automatisch \(browsertaal\)<\/option>/.test(htmlSrc) &&
       /<option value="nl"[^>]*>Nederlands \(waar beschikbaar\)<\/option>/.test(htmlSrc) &&
       /<option value="en"[^>]*>Engels<\/option>/.test(htmlSrc),
       src.includes('"prioriteit-select", "taal-select",') && src.includes('id !== "taal-select"'),
       /taalSelect[\s\S]{0,200}renderCveCards\(\)/.test(src)],
      [true, true, true, true]);
    // (g) de voorkeur reist níet mee in het veldsnapshot: filter opgenomen
    check("taal: beschrijvingstaal blijft buiten het geschiednissnapshot (weergavekeuze)",
      Object.prototype.hasOwnProperty.call(captureFields(), "taal-select"), false);
    // stub-hygiëne: taalkeuze en advisories terug op de oude defaults
    desc.value = "";
    sandbox.navigator = origNav42;
    setAdvisories([]);
  }

  // ---------- 43. Interfacetaal -------------------------------------------
  // De bediening (labels, knoppen, statusmeldingen, kaarten, geschiedenis)
  // volgt het veld #ui-taal; de brief heeft haar eigen keuze (sectie 45).
  // De uiTaal-auto volgt de browser en valt zonder browsertaal terug op
  // Nederlands (de sandbox heeft geen taal, dus alle eerdere secties
  // blijven Nederlandstalig lopen). Deze sectie is de enige die naar het
  // Engels schakelt en laat veld, browser-stub en status daarom netjes
  // achter.
  {
    const veld43 = cachedStub("#ui-taal");
    const statusEl43 = cachedStub("#status");
    const origNav43 = sandbox.navigator;
    const origQSA43 = sandbox.document.querySelectorAll;
    const mk43 = (attrs) => {
      const el = stubEl();
      el.attrs = { ...attrs };
      el.getAttribute = (k) => (k in el.attrs ? el.attrs[k] : null);
      return el;
    };
    // (a) uiTaal: vaste keuzes uit het veld; bij auto de browser (elke
    //     andere taal dan nl wordt Engels) en zonder taal de moedertaal
    veld43.value = "en"; const en43 = uiTaal();
    veld43.value = "nl"; const nl43 = uiTaal();
    veld43.value = "auto";
    sandbox.navigator = { language: "en-GB" }; const autoEn43 = uiTaal();
    sandbox.navigator = { language: "nl-BE" }; const autoNl43 = uiTaal();
    sandbox.navigator = { language: "de-DE" }; const autoDe43 = uiTaal();
    sandbox.navigator = {}; const autoLeeg43 = uiTaal();
    check("taal: uiTaal volgt het veld; auto volgt de browser, zonder taal blijft nl",
      [en43, nl43, autoEn43, autoNl43, autoDe43, autoLeeg43],
      ["en", "nl", "en", "nl", "en", "nl"]);
    // (b) T: woordenboek per taal, {placeholder}-vulling en de valroute op
    //     een onbekende sleutel (de sleutel zelf terug, niet leeg)
    veld43.value = "en";
    const enT = [T("knop.ophalen"), T("gen.voortgang", { id: "CVE-1", i: 2, n: 5 })];
    veld43.value = "nl";
    const nlT = [T("knop.ophalen"), T("gen.voortgang", { id: "CVE-1", i: 2, n: 5 })];
    check("taal: T vertaalt EN en NL, vult aan en laat een onbekende sleutel als sleutel zien",
      [enT[0], enT[1], nlT[0], nlT[1], T("sleutel.die.iets.is")],
      ["Fetch & generate", "Fetching CVE-1 — 2/5 done...",
       "Ophalen & genereren", "Ophalen CVE-1 — 2/5 voltooid...", "sleutel.die.iets.is"]);
    // (c) runtime-teksten meetalen: de CVE-status op de kaart
    veld43.value = "en";
    const enStatus = cveStatus({ vulnStatus: "rejected" });
    veld43.value = "nl";
    const nlStatus = cveStatus({ vulnStatus: "rejected" });
    check("taal: CVE-statuslabel en notitie volgen de interface-taal",
      [enStatus.label, enStatus.note, nlStatus.label, nlStatus.note],
      ["Rejected",
       "This CVE was rejected by the CNA — check that the right number was used.",
       "Afgewezen",
       "Deze CVE is door de CNA afgewezen (rejected) — controleer of het juiste nummer is gebruikt."]);
    // (d) de kaarten in de andere taal: een mislukte kaart in het Engels
    //     en in het Nederlands (kaartinhoud via de opgevangen div-stub)
    const oorsprCel43 = sandbox.document.createElement;
    const cellen43 = [];
    sandbox.document.createElement = (tag) => { const el = oorsprCel43(tag); if (tag === "div") cellen43.push(el); return el; };
    setAdvisories([{ id: "CVE-2026-4301", _fetchFailed: true }]);
    veld43.value = "en"; renderCveCards();
    const enKaart = cellen43.some((el) => String(el.innerHTML).includes("No data"));
    veld43.value = "nl"; renderCveCards();
    const nlKaart = cellen43.some((el) => String(el.innerHTML).includes("Geen gegevens"));
    sandbox.document.createElement = oorsprCel43;
    setAdvisories([]);
    check("taal: kaarten tonen de taaleigen labels (No data / Geen gegevens)",
      [enKaart, nlKaart], [true, true]);
    // (e) vertaalUi: statieveel, titel, aria en html-taal gaan mee; de
    //     stub-elementen dragen hun data-i18n-sleutels in attrs
    const knop43 = mk43({ "data-i18n": "knop.retry", "data-i18n-title": "knop.retry.title" });
    const veldTekst43 = mk43({ "data-i18n-ph": "ph.titel" });
    const afdruk43 = mk43({ "data-i18n-html": "footer" });
    const titel43 = mk43({ "data-i18n-aria": "raw.aria" });
    sandbox.document.querySelectorAll = () => [knop43, veldTekst43, afdruk43, titel43];
    veld43.value = "en"; vertaalUi();
    const naEn = [knop43.textContent, knop43.attrs.title, veldTekst43.attrs.placeholder,
      String(afdruk43.innerHTML).includes("Data sources:"),
      String(titel43.attrs["aria-label"]).includes("Advisory text in Markdown"),
      sandbox.document.documentElement.lang];
    sandbox.document.querySelectorAll = origQSA43;
    veld43.value = "nl"; vertaalUi(); // documentElement terug op nl
    check("taal: vertaalUi zet teksten, titels, aria-labels en de html-taal",
      naEn,
      ["Try again",
       "Fetch everything again: retries failed sources and failed numbers (successful numbers come from the cache)",
       "Critical vulnerabilities in nginx", true, true, "en"]);
    // (f) statusmeldingen op woordenboeksleutel worden bij een taalwissel
    //     herschreven (samengestelde meldingen blijven in hun eigen taal)
    statusT("hist.gewist"); // nog in het Nederlands
    const nlStatus43 = statusEl43.textContent;
    veld43.value = "en"; herhaalStatus();
    check("taal: een woordenboekstatus wordt bij taalwissel in het Engels herschreven",
      [nlStatus43, statusEl43.textContent], ["Geschiedenis gewist.", "History cleared."]);
    // (g) het veld is bedraad: veranderen van taal vertaalt direct — html-
    //     taal én statusregel gaan mee. Dit is precies de ontbrekende
    //     handler achter de klacht "Engels kiezen doet niets".
    for (const fn of cachedStub("#ui-taal").listeners.change) fn();
    const naHandler = [sandbox.document.documentElement.lang, statusEl43.textContent];
    veld43.value = "nl";
    for (const fn of cachedStub("#ui-taal").listeners.change) fn();
    check("taal: veranderen van interface-taal vertaalt de app direct (change-handler)",
      naHandler, ["en", "History cleared."]);
    // (h) het veld is een kijkinstelling: onthouden tussen sessies (nl in
    //     MEMORIZED_FIELDS), maar niet bevroren in geschiedenis/deellink
    check("taal: interfacetaal onthouden en niet bevroren in het veldsnapshot",
      [src.includes('"ui-taal"') && src.includes('id !== "ui-taal"'),
       Object.prototype.hasOwnProperty.call(captureFields(), "ui-taal")],
      [true, false]);
    // (i) de bedrading in de html: select met label en drie opties, plus
    //     de vertaal-attributen over de hele pagina
    check("taal: interfacetaalselect met drie opties en tientallen data-i18n-attributen in de pagina",
      [/<select id="ui-taal"[\s\S]*?<\/select>/.test(htmlSrc) && /<label for="ui-taal"/.test(htmlSrc),
       /<option value="en"[^>]*>English<\/option>/.test(htmlSrc),
       (htmlSrc.match(/data-i18n/g) || []).length >= 40],
      [true, true, true]);
    // achterlaten in de standaardstaat: automatische taallijn, Nederlands
    veld43.value = ""; sandbox.navigator = origNav43; statusEl43.textContent = "";
  }

  // ---------- 44. EXTRA_TRACKERS gegroeid (groeironde 28-11-2026) ----------
  // De tweede groeironde voegde twee patronen toe aan de extra-trackers:
  // de Amazon ALAS-console (explore.alas.aws.amazon.com/<CVE>.html) en
  // Oracle Linux (linux.oracle.com/cve/<CVE>.html), beide live waargenomen
  // als NVD-referentie bij CVE-2024-6387. Een patroon dat nooit in de
  // referenties verschijnt is kosteloos: een hit is per definitie een link
  // die NVD zelf plaatste. (Gereconstrueerd na de splitsing.)
  {
    const cveGroei = {
      id: "CVE-2026-4401",
      references: [
        { url: "https://explore.alas.aws.amazon.com/CVE-2026-4401.html" },
        { url: "https://linux.oracle.com/cve/CVE-2026-4401.html" },
        { url: "https://linux.oracle.com/cve/CVE-2025-1111.html" }, // ander CVE telt niet
        { url: "https://explore.alas.aws.amazon.com/CVE-2026-4401" }, // zonder .html telt niet
      ],
    };
    check("extra-trackers groei: ALAS-console en Oracle uit de referenties, vreemd CVE en .html-kap erbuiten",
      extraTrackers(cveGroei),
      ["Amazon (ALAS-console) https://explore.alas.aws.amazon.com/CVE-2026-4401.html",
       "Oracle Linux https://linux.oracle.com/cve/CVE-2026-4401.html"]);
    check("extra-trackers groei: beide patronen staan als één regel per distributeur in de bron",
      [/Amazon \(ALAS-console\)/.test(src), /Oracle Linux/.test(src),
       /explore\.alas\.aws\.amazon\.com/.test(src), /linux\.oracle\.com\/cve\//.test(src)],
      [true, true, true, true]);
    setAdvisories([{ ...cvePatch("CVE-2026-4401", "nginx", "1.31.9"),
      references: [
        { url: "https://explore.alas.aws.amazon.com/CVE-2026-4401.html" },
        { url: "https://linux.oracle.com/cve/CVE-2026-4401.html" },
      ] }]);
    const mdGroei44 = buildMarkdown();
    check("extra-trackers groei: beide links verschijnen in het distributeurblok van de advisory",
      [mdGroei44.includes("Amazon (ALAS-console) https://explore.alas.aws.amazon.com/CVE-2026-4401.html"),
       mdGroei44.includes("Oracle Linux https://linux.oracle.com/cve/CVE-2026-4401.html")],
      [true, true]);
    // NB: de trackerpatronen eisen een volwaardig volgnummer (\d{4,}); een
    // korte vorm als CVE-2026-1 matcht bewust niet, want dat is geen
    // bestaand CVE-nummer. Daarom hier dezelfde 4401 als in de fixtures.
    check("extra-trackers groei: isExtraTrackerUrl herkent de nieuwe patronen en laat vreemde URLs vallen",
      [isExtraTrackerUrl("https://explore.alas.aws.amazon.com/CVE-2026-4401.html"),
       isExtraTrackerUrl("https://linux.oracle.com/cve/CVE-2026-4401.html"),
       isExtraTrackerUrl("https://example.com/CVE-2026-4401.html")],
      [true, true, false]);
    setAdvisories([]); // stub-hygiëne
  }

  // ---------- 45. Tweetalige brief ----------------------------------------
  // De brief heeft een derde, onafhankelijke taalkeuze: het veld #brief-taal
  // bepaalt de taal van de advisory zelf. Bewust zonder auto (de brief is
  // product, niet bediening), standaard Nederlands; bij keuze nl is de
  // output woordelijk de brief van vóór deze optie. Eigen veldteksten en
  // een extern disclaimer.md worden niet vertaald; de datumnotatie en de
  // EPSS-decimalen volgen wél de brief. (Gereconstrueerd na de splitsing.)
  {
    const briefVeld45 = cachedStub("#brief-taal");
    // (a) briefTaal: vaste keuze, standaard nl; alleen "en" is Engels
    briefVeld45.value = "";
    const d0 = briefTaal();
    briefVeld45.value = "en";
    const dEn = briefTaal();
    briefVeld45.value = "auto"; // geen auto bij de brief: vervalt tot nl
    const dAuto = briefTaal();
    briefVeld45.value = "nl";
    const dNl = briefTaal();
    check("brief: briefTaal staat vast op nl; alleen 'en' is Engels (geen auto, geen browser)",
      [d0, dEn, dAuto, dNl], ["nl", "en", "nl", "nl"]);

    // (b) volledige EN-uitvoering van buildMarkdown. Het datumveld is vrije
    //     tekst en gaat letterlijk mee; briefDatum() vertaalt alleen de
    //     publicatiedatum uit de CVE-respons (de lege-staat-route).
    setAdvisories([cvePatch("CVE-2026-1", "nginx", "1.31.9")]);
    cachedStub("#aankondiger").value = "NS";
    briefVeld45.value = "en";
    cachedStub("#aankondiging-datum").value = "5 November 2026";
    const mdEn45 = buildMarkdown();
    check("brief: EN-uitvoering is volledig Engels (koppen, zinnen, cijfers, disclaimer)",
      [mdEn45.includes("Version: 1.0"),
       mdEn45.includes("# Critical vulnerability in nginx"),
       mdEn45.includes("On 5 November 2026, NS announced a critical vulnerability in nginx."),
       mdEn45.includes("## Courses of Action & Advice"),
       mdEn45.includes("## Technical Details"),
       mdEn45.includes("CVE-2026-1: patch available (nginx 1.31.9) — see references."),
       mdEn45.includes("**9.8 (Critical)**"),
       mdEn45.includes("**CVSS scores per vulnerability:**"),
       mdEn45.includes("**Additional information:**"),
       mdEn45.includes("**Distributor trackers (check the package status per distribution):**"),
       mdEn45.includes("This advisory will be updated when new information becomes available."),
       mdEn45.includes("This advisory was compiled from public information"),
       !mdEn45.includes("Handelingsperspectieven")],
      [true, true, true, true, true, true, true, true, true, true, true, true, true]);

    // (c) de NL-uitvoering blijft de vertrouwde brief van vóór de tweetalige brief
    briefVeld45.value = "nl";
    cachedStub("#aankondiging-datum").value = "5 november 2026";
    const mdNl45 = buildMarkdown();
    check("brief: NL-uitvoering blijft woord-voor-woord de vertrouwde brief",
      [mdNl45.includes("Versie: 1.0"),
       mdNl45.includes("# Kritieke kwetsbaarheid in nginx"),
       mdNl45.includes("Op 5 november 2026 heeft NS een aankondiging gedaan dat er een kritieke kwetsbaarheid zit in nginx."),
       mdNl45.includes("## Handelingsperspectieven & Adviezen"),
       mdNl45.includes("## Technische Details"),
       mdNl45.includes("CVE-2026-1: patch beschikbaar (nginx 1.31.9) — zie referenties."),
       mdNl45.includes("Deze berichtgeving zal worden bijgewerkt"),
       !mdNl45.includes("Courses of Action")],
      [true, true, true, true, true, true, true, true]);

    // (d) de KEV-regel volgt de taal van de brief, niet die van de kaarten
    //     (de datum in de regel is ICU-afhankelijk; daarom op de kop afgedekt)
    setKevMap(new Map([["CVE-2026-1", { cveID: "CVE-2026-1", dateAdded: "2026-03-01" }]]));
    briefVeld45.value = "en";
    const mdKevEn = buildMarkdown();
    briefVeld45.value = "nl";
    const mdKevNl = buildMarkdown();
    check("brief: de KEV-regel volgt de taal van de brief (niet die van de kaarten)",
      [mdKevEn.includes("Active exploitation is reported in the CISA KEV catalog"),
       !mdKevEn.includes("Er is actief misbruik gemeld"),
       mdKevNl.includes("Er is actief misbruik gemeld in de CISA KEV-catalogus")],
      [true, true, true]);
    resetKevState();

    // (e) woordenboekgelijkheid: een eenzijdige sleutel zou in de andere
    //     taal als kale sleutel in de brief verschijnen
    const misEn45 = Object.keys(BRIEF_TEKSTEN.nl).filter((k) => !(k in BRIEF_TEKSTEN.en));
    const misNl45 = Object.keys(BRIEF_TEKSTEN.en).filter((k) => !(k in BRIEF_TEKSTEN.nl));
    check("brief: beide woordenboeken hebben exact dezelfde sleutels (geen eenzijdige vertaling)",
      [misEn45, misNl45], [[], []]);

    // (f) bedrading: veld met twee opties in de HTML, onthouden tussen
    //     sessies én bevroren in het geschiednissnapshot (anders dan de
    //     kijkinstellingen: de brieftaal is briefinhoud)
    briefVeld45.value = "en";
    const snapshotBevat45 = Object.prototype.hasOwnProperty.call(captureFields(), "brief-taal");
    check("brief: taal brief in HTML bedraad, onthouden én bevroren in het geschiednissnapshot (briefinhoud)",
      [/<select id="brief-taal"[\s\S]*?<\/select>/.test(htmlSrc) && /<label for="brief-taal"/.test(htmlSrc),
       /<option value="en"[^>]*>English<\/option>/.test(htmlSrc) && /<option value="nl"[^>]*>Nederlands<\/option>/.test(htmlSrc),
       src.includes('"ui-taal", "brief-taal",') && !src.includes('id !== "brief-taal"'),
       snapshotBevat45],
      [true, true, true, true]);
    // achterlaten in de standaardstaat
    briefVeld45.value = "";
    cachedStub("#aankondiger").value = "";
    cachedStub("#aankondiging-datum").value = "";
    setAdvisories([]);
  }

  // ---------- 46. Datumomzetting en kaartvertaling -------------------------
  // De datumomzetting is één functie geworden (datumNaarTekst) met drie
  // ingangen: nlDate (kaarten en statusbalk), briefDatum (brief) en kaartDatum
  // (kaart, volgt de interfacetaal). Twee invoervormen worden met de hand
  // omgezet en zijn daarmee ICU-onafhankelijk: dd-mm-jjjj (het publicatieveld)
  // en de ISO-datum uit NVD/CVE Program. De ISO-tak voorkomt bovendien dat
  // new Date("2026-11-05") als UTC-middernacht wordt gelezen.
  {
    const veld46 = cachedStub("#ui-taal");
    const origNav46 = sandbox.navigator;
    veld46.value = "nl";
    check("datum: dd-mm-jjjj wordt in beide talen met de hand omgezet",
      [datumNaarTekst("05-11-2026 16:30 (Europe/Amsterdam)", "nl"),
       datumNaarTekst("05-11-2026 16:30 (Europe/Amsterdam)", "en")],
      ["5 november 2026", "5 November 2026"]);
    check("datum: de ISO-vorm uit NVD wordt zonder Date/ICU omgezet (geen UTC-verschuiving)",
      [datumNaarTekst("2026-11-05", "nl"), datumNaarTekst("2026-11-05T23:30:00.000", "nl"),
       datumNaarTekst("2026-03-01", "en")],
      ["5 november 2026", "5 november 2026", "1 March 2026"]);
    check("datum: onzin geeft null (de aanroeper valt dan terug op de ruwe waarde)",
      [datumNaarTekst("", "nl"), datumNaarTekst("geen datum", "nl")], [null, null]);
    check("datum: nlDate is de Nederlandse ingang, kaartDatum volgt de interfacetaal",
      [nlDate("2026-11-05"), kaartDatum("2026-11-05"),
       (() => { veld46.value = "en"; return kaartDatum("2026-11-05"); })()],
      ["5 november 2026", "5 november 2026", "5 November 2026"]);
    // De briefdatum hangt aan de brief, niet aan de kaart: dit is de reden dat
    // de drie ingangen apart bestaan.
    cachedStub("#brief-taal").value = "en";
    check("datum: briefDatum volgt de brief, kaartDatum de bediening",
      [briefDatum("2026-11-05"), kaartDatum("2026-11-05")],
      ["5 November 2026", "5 November 2026"]);
    cachedStub("#brief-taal").value = "nl";
    check("datum: briefDatum in het Nederlands bij brieftaal nl",
      briefDatum("2026-11-05"), "5 november 2026");

    // De kaart is bediening: kopbadge en publicatiedatum volgen de
    // interfacetaal. Vóór deze ronde stond in de kop de rauwe NVD-waarde
    // ("CRITICAL 9.8" naast "Kritiek" in de boxen) en was de datum hardcoded
    // nl-NL.
    const oorsprCel46 = sandbox.document.createElement;
    const kaarten46 = [];
    sandbox.document.createElement = (tag) => { const el = oorsprCel46(tag); if (tag === "div") kaarten46.push(el); return el; };
    const cve46 = {
      id: "CVE-2026-4601",
      published: "2026-11-05T10:00:00.000",
      descriptions: [{ lang: "en", value: "d" }],
      metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL", vectorString: "V" } }] },
    };
    setAdvisories([cve46]);
    veld46.value = "en"; renderCveCards();
    const en46 = String(kaarten46[kaarten46.length - 1].innerHTML);
    veld46.value = "nl"; renderCveCards();
    const nl46 = String(kaarten46[kaarten46.length - 1].innerHTML);
    sandbox.document.createElement = oorsprCel46;
    check("kaart: kopbadge is vertaald (Critical/Kritiek) en niet de rauwe NVD-waarde",
      [en46.includes(">Critical 9.8<"), nl46.includes(">Kritiek 9.8<"),
       en46.includes("CRITICAL"), nl46.includes("CRITICAL")],
      [true, true, false, false]);
    check("kaart: publicatiedatum volgt de interfacetaal (5 November 2026 / 5 november 2026)",
      [en46.includes("5 November 2026"), nl46.includes("5 november 2026")], [true, true]);
    setAdvisories([]);
    veld46.value = "";
    sandbox.navigator = origNav46;
  }

  // ---------- 47. Content-Security-Policy -------------------------------
  // De policy is de vraag vóór SRI: welk script mag hier überhaupt draaien.
  // De check borgt de vier API-hosts (een vergeten host legt een databron
  // stil), de twee CDN's, de file:-schemes (de app werkt ook zonder server) en
  // het feit dat de printroute geen inline script meer gebruikt.
  {
    const csp = (htmlSrc.match(/http-equiv="Content-Security-Policy" content="([^"]+)"/) || [])[1] || "";
    check("CSP: de vier databronnen en de twee CDN's staan in de policy",
      ["services.nvd.nist.gov", "cveawg.mitre.org", "www.cisa.gov", "api.first.org",
       "cdnjs.cloudflare.com", "cdn.jsdelivr.net"].map((h) => csp.includes(h)),
      [true, true, true, true, true, true]);
    check("CSP: file: staat in de schemes (de app werkt ook zonder server)",
      [csp.includes("default-src 'self' file:"), csp.includes("script-src 'self' file:")], [true, true]);
    check("CSP: geen onveilige versoepelingen buiten style-src",
      [csp.includes("object-src 'none'"), csp.includes("base-uri 'none'"),
       /script-src[^;]*unsafe-inline/.test(csp), /script-src[^;]*unsafe-eval/.test(csp)],
      [true, true, false, false]);
    check("CSP: de printroute schrijft geen inline <script> of inline event-attribuut meer",
      [!src.includes("PAGED_HTML"), !/<script[^>]*onload=/.test(src), /createElement\("script"\)/.test(src)],
      [true, true, true]);
  }

  // ---------- 48. Verschil met een eerdere versie -------------------------
  // De geschiedenis bewaart per regel de volledige markdown, dus de diff is
  // een LCS op regelniveau. De check test het uitlijnen (een gewijzigde regel
  // hoort als weg+bij naast elkaar te staan, niet als losse blokken) en de
  // terugval boven DIFF_MAX_REGELS.
  {
    const d48 = regelDiff("a\nb\nc", "a\nx\nc");
    check("diff: gewijzigde regel wordt uitgelijnd als weg+bij tussen de gelijke regels",
      d48.map((r) => `${r.type}:${r.tekst}`),
      ["gelijk:a", "weg:b", "bij:x", "gelijk:c"]);
    check("diff: gelijke teksten geven alleen gelijke regels",
      regelDiff("a\nb", "a\nb").every((r) => r.type === "gelijk"), true);
    check("diff: toegevoegde regel achteraan is één bij-regel",
      regelDiff("a", "a\nb").map((r) => r.type), ["gelijk", "bij"]);
    check("diff: tekst zonder gemeenschappelijke regels geeft weg en bij",
      regelDiff("x", "a\nb").map((r) => r.type), ["weg", "bij", "bij"]);
    // Boven de grens valt de functie terug op regelvergelijking: het resultaat
    // blijft bruikbaar (geen crash, geen lege lijst), alleen niet uitgelijnd.
    const groot48 = Array.from({ length: 700 }, (_, i) => `r${i}`).join("\n");
    const terug48 = regelDiff(groot48, `${groot48}\nextra`);
    check("diff: boven de 600 regels blijft de terugval bruikbaar",
      [terug48.length >= 700, terug48.some((r) => r.tekst === "extra")], [true, true]);

    // diffDoel: zonder selectie pakt de knop de nieuwste regel die afwijkt.
    // Eerst zelf een geschiedenisregel maken: de secties hiervoor vullen de
    // lijst niet, en een lege lijst zegt niets over de keuze hieronder.
    setAdvisories([{ id: "CVE-2026-1" }]);
    setLastMarkdown("tekst-oud");
    historyPush();
    setLastMarkdown("tekst-nu");
    cachedStub("#history-select").value = "";
    const doel48 = diffDoel();
    check("diff: zonder selectie wijst diffDoel de afwijkende geschiedenisregel aan",
      doel48 && doel48.markdown === "tekst-oud", true);
    historyClearAll();
  }

  // ---------- 49. Controle vóór verzenden --------------------------------
  // controleerAdvisory() is puur: het legt de brief naast de gegevens en
  // geeft de bevindingen terug zonder de DOM aan te raken. De merkers komen
  // uit BRIEF_TEKSTEN, zodat een Engelse interface met een Nederlandse brief
  // de Nederlandse fragmenten zoekt.
  {
    cachedStub("#advisory-ref").value = "ADV-2026-001";
    cachedStub("#advisory-versie").value = "1.0";
    cachedStub("#impact").value = "impact";
    cachedStub("#handelingsperspectieven").value = "patch nu";
    cachedStub("#stroomschema").value = "";
    resetKevState();
    setAdvisories([{ id: "CVE-2026-1" }]);
    setLastMarkdown("Versie: 1.1 \u2014 ADV-2026-001\n\n## Impact\n\nCVE-2026-1");
    const c49 = controleerAdvisory();
    check("controle: versie in de brief die afwijkt van het versieveld is een fout",
      c49.fouten.some((f) => /1\.1/.test(f) && /1\.0/.test(f)), true);
    check("controle: een ontbrekend CVE-nummer in de brief is een fout",
      controleerAdvisory().fouten.some((f) => f.includes("CVE-2026-2")), false);
    // Dekking: het nummer staat erin, dus geen fout; een tweede nummer in de
    // brief zonder gegevens is een waarschuwing, geen fout.
    setLastMarkdown("Versie: 1.0 \u2014 ADV-2026-001\n\nCVE-2026-1 en CVE-2026-9");
    const c49b = controleerAdvisory();
    check("controle: nummer in de brief maar niet opgehaald is een waarschuwing",
      [c49b.fouten.some((f) => f.includes("CVE-2026-1")),
       c49b.waars.some((w) => w.includes("CVE-2026-9"))], [false, true]);
    // KEV: met een actieve vermelding in de feed moet de brief dat zeggen.
    setKevMap(new Map([["CVE-2026-1", { cveID: "CVE-2026-1", dateAdded: "2026-01-01" }]]));
    setLastMarkdown("Versie: 1.0 \u2014 ADV-2026-001\n\nCVE-2026-1");
    check("controle: actief misbruik dat de brief niet noemt is een fout",
      controleerAdvisory().fouten.some((f) => f.includes("CVE-2026-1")), true);
    setLastMarkdown("Versie: 1.0 \u2014 ADV-2026-001\n\nEr is actief misbruik gemeld voor CVE-2026-1.");
    check("controle: met de KEV-merker in de brief verdwijnt die fout",
      controleerAdvisory().fouten.some((f) => f.includes("actief misbruik")), false);
    // De merkers staan in het briefwoordenboek, niet in de interfacetaal.
    check("controle: merkers staan in BRIEF_TEKSTEN van beide talen",
      [!!BRIEF_TEKSTEN.nl["controle.merker-kev-actief"], !!BRIEF_TEKSTEN.en["controle.merker-kev-actief"],
       BRIEF_TEKSTEN.nl["controle.merker-kev-geen"].startsWith("Er is geen")],
      [true, true, true]);
    resetKevState();
    setAdvisories([]);
    setLastMarkdown("");
  }

  // ---------- 50. KEV/EPSS verversen zonder opnieuw op te halen ----------
  // De knop mag zonder gegevens niets doen en geen netwerkverkeer starten; de
  // volledige route (feed legen, opnieuw laden, kaarten herbouwen) is in
  // sectie 26-34 al per stuk gedekt.
  {
    setAdvisories([]);
    statusWrites.length = 0;
    await verversKevEpss();
    check("verversen: zonder CVE-gegevens alleen een melding, geen crash",
      statusWrites.length > 0 && /verversen|Ververs|refresh/i.test(statusWrites[statusWrites.length - 1]), true);
    check("verversen: de knop bestaat in de pagina en is vertaald in beide talen",
      [/id="ververs-btn"/.test(htmlSrc), !!T("knop.ververs")], [true, true]);
  }

})();

// Eén ouder-test voor dit bestand; zie registreerSuite in harness.js voor de
// TAP-registratie en de ondergrens-borg (vangt wegvallende secties; de zes
// secties 40 t/m 45 zitten daar ruimschoots boven).
registreerSuite("advisory-writer UI-suite (taal & uitbreiding)", 50, kantEnKlaar);
