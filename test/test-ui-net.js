/* UI-suite, deel 3 van 4: NETWERK & MELDINGEN (secties 26 t/m 39 en 51).
   Afbreekbare achtergrondverzoeken, de printdialoog-plaatjeswacht, de
   consistentieblokken, de fetch-timeout en stroomschemaschema's, de
   NVD-bundeling, klembord, uitval-cooldown, compactie, de nitjesronde,
   de parallelfase, de stroomschema-weigering, de deellink op file://,
   de retry-knop, en tot slot de sneltoets Ctrl/Cmd+Enter met de
   README-splitsing (sectie 51). Zelfde sandbox en check-hulp als de kern
   (harness.js); wachttijden staan op de TIJD_SCHAAL-schaal (0,1): de
   app-timers van de printdialoog (250 ms styling, 3 s cap, 4 s watchdog)
   en van de aria-busy-debounce (400 ms) zijn in de wachttijden meegerekend. */
"use strict";

const {
  noop, cachedStub, sandbox, src, htmlSrc, cssSrc, api, statusWrites,
  check, registreerSuite,
} = require("./harness.js");

const {
  fetchJson, loadKev, resetKevState, kevState, laadEpss, clearEpssCache, epssInfo,
  exportPdfPrinten, stroomRegelTekst, stroomWaarschuwing, toonStroomStatus,
  fetchNvdBatch, NVD_BATCH_MAX, clearCveCache, generate, getAdvisories,
  compactAdvisory, compactConfigurations, extractProducts, setAdvisories, setLastMarkdown, historyPush, historyRead,
  buildMarkdown, mdToHtml, kevInfo, kevKoelUit, epssKoelUit, setStatus,
  maxSeverity, impactFromCvss,
  clearKevCache, wachtOpPlaatjes, controleerAdvisory, bevatEenVan,
  CONTROLE_ALTERNATIEVEN, setKevMap, T, UI_TEKSTEN,
  crc32, utf8Bytes, zipStore, xmlEsc, docxRuns, mdKaal, buildDocx, exportDocx,
} = api;

cachedStub("#prioriteit-select").value = "auto";

const kantEnKlaar = (async () => {

  // --- 26. Afbreekbare achtergrondverzoeken (KEV/EPSS bij herstel) ---------
  // Een nieuwe generatie kapt de KEV-/EPSS-
  // verzoeken die restoreState op de achtergrond start af (AbortController),
  // zodat een trage lopende call niet alsnog over het nieuwe resultaat heen
  // renderde. Afbreken is géén uitval: kevFailed/epssFailed blijven uit en
  // de volgende beurt probeert het gewoon. De controller-zelf is DOM-
  // gedrag (in de sandbox afwezig, dus daar draait de route zonder signaal);
  // de signaal-doorifte, de AbortError-behandeling en de bedrading worden
  // hier dynamisch en statisch gecheckt.
  let seenSignal = null;
  // Alleen het verzoek van fetchJson zelf telt mee: de app-start doet nog
  // een disclaimer-fetch (loadDisclaimer) die in een microtask ná deze
  // await afgaat en anders als laatste het signaal met undefined
  // overschreef (de init loopt door tot ná de eerste await van de test).
  sandbox.fetch = async (url, opts) => {
    if (String(url).includes("x/y")) seenSignal = opts && opts.signal;
    return { ok: true, json: async () => ({ ok: 1 }) };
  };
  await fetchJson("https://x/y", { tries: 1, signal: "SIGNAALTJE" });
  check("afbreken: fetchJson geeft het signaal door aan fetch", seenSignal, "SIGNAALTJE");
  let abortPogingen = 0;
  sandbox.fetch = async () => { abortPogingen++; const e = new Error("afgebroken"); e.name = "AbortError"; throw e; };
  let abortGegooid = false;
  try { await fetchJson("https://x/y", { tries: 3, baseDelay: 1 }); }
  catch (e) { abortGegooid = e.name === "AbortError"; }
  check("afbreken: AbortError is een bewuste afbreking en wordt niet opnieuw geprobeerd",
    [abortPogingen, abortGegooid], [1, true]);
  resetKevState();
  let kevPogingen = 0;
  // NB: beide opslagen expliciet leegmaken. Eerdere secties (de generate-
  // runs) kunnen de KEV-feed al bewaard hebben - sinds V1 in localStorage,
  // niet meer in sessionStorage - en die cache doet loadKev de fetch
  // overslaan; dan telt kevPogingen één te laag. resetKevState wist de
  // KEV-lijst inmiddels zelf, maar de sessieopslag (CVE-cache) blijft staan.
  sandbox.sessionStorage.clear();
  sandbox.fetch = async () => { kevPogingen++; const e = new Error("afgebroken"); e.name = "AbortError"; throw e; };
  await loadKev({});
  check("afbreken: een afgebroken KEV-verzoek blijft géén uitval (map leeg, failed uit)",
    kevState(), { map: null, failed: false });
  resetKevState(); // alleen de in-memory vlaggen wissen, de sessie-cache staat leeg
  // NB: ook deze tweede stub verhoogt kevPogingen. De eerdere versie van deze
  // stub vergat de increment, waardoor de teller op één bleef terwijl het
  // gedrag (nieuw verzoek na een afbreking) juist wél klopte: de check
  // faalde op de telling, niet op de retry.
  sandbox.fetch = async () => { kevPogingen++; return { ok: true, json: async () => ({ vulnerabilities: [{ cveID: "CVE-2026-KEV", dateAdded: "2026-01-01" }] }) }; };
  await loadKev();
  check("afbreken: na een afbreking probeert de volgende KEV-beurt wél en laadt de feed",
    [kevPogingen, kevState().map, !!kevInfo({ id: "CVE-2026-KEV" })], [2, 1, true]);
  clearEpssCache();
  sandbox.fetch = async () => { const e = new Error("afgebroken"); e.name = "AbortError"; throw e; };
  await laadEpss(["CVE-2026-7"]);
  const epssNaAfbraak = epssInfo({ id: "CVE-2026-7" });
  sandbox.fetch = async () => ({ ok: true, json: async () => ({ data: [{ cve: "CVE-2026-7", epss: "0.42", percentile: "0.9", date: "2026-11-21" }] }) });
  await laadEpss(["CVE-2026-7"]);
  check("afbreken: een afgebroken EPSS-beurt is geen uitval en de volgende laadt wél",
    [epssNaAfbraak, epssInfo({ id: "CVE-2026-7" }).score], [null, 0.42]);
  check("afbreken: beide loaders keren bij AbortError terug zónder uitval te markeren",
    (src.match(/if \(e\.name === "AbortError"\) return;/g) || []).length, 2);
  check("afbreken: restoreState bundelt KEV/EPSS in één herbouw met eigen controller",
    [/achtergrondRun = controller/.test(src), /Promise\.all\(laden\)/.test(src),
     /if \(nogGeldig\(\)\)/.test(src)], [true, true, true]);
  check("afbreken: een nieuwe generatie kapt de achtergrondrun af",
    [/if \(achtergrondRun\) \{/.test(src), /achtergrondRun\.abort\(\)/.test(src)], [true, true]);

  // --- 27. Printdialoog wacht op nog ladende afbeeldingen -----------------
  // Een stroomschema-afbeelding vanaf een trage
  // URL was bij het afdrukken nog niet geladen en gaf een lege vlek in de
  // print. De app loopt na het load-event expliciet de documentafbeeldingen
  // na: printen pas als elk beeld laadt of faalt, met een cap zodat een
  // onbereikbaar plaatje de dialoog niet oneindig ophoudt. Het load-event
  // kan bovendien de about:blank-slag vangen, dus printen gebeurt maximaal
  // één keer per exportbeurt. De iframe-stub levert hiervoor een
  // document.images en print-notulerende contentWindow. De wachttijden zijn
  // de ongeschaalde wachttijden van de suite vóór TIJD_SCHAAL, gedeeld door
  // de schaal 10 (25-ms-printvertraging en 300-ms-cap in de app-sandbox).
  const oorsprPrint = sandbox.document.createElement;
  const mkPrintEnv = (images) => {
    const prints = [];
    const el = {
      style: {}, attrs: {}, setAttribute(k, v) { this.attrs[k] = v; },
      listeners: {}, addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); },
      removed: false, remove() { this.removed = true; },
      contentWindow: {
        document: {
          open: noop, write: noop, close: noop, images,
          // De printroute hangt de paged.js-polyfill zelf aan het
          // printdocument (geen inline script, zie de CSP in index.html),
          // dus createElement en head zijn nodig.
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
  setLastMarkdown("printtest");
  // Sinds paged.js print de dialoog pas als ZOWEL de plaatjeswacht
  // als het paged-script zich heeft gemeld. Deze sectie test de plaatjeswacht
  // zelf en simuleert daarom het goedkoopste paged-sein: het onerror-pad
  // (CDN afwezig) → kaal printen, precies het oude gedrag. Sectie 41 (deel 4)
  // test de paged-route zelf.
  const imgTrage = { complete: false, listeners: {}, addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); } };
  const elTrage = mkPrintEnv([imgTrage]);
  exportPdfPrinten();
  elTrage.contentWindow.pdfPagedScriptMislukt(); // CDN afwezig: kaal printen
  elTrage.onload();
  await new Promise((r) => setTimeout(r, 40)); // 25 ms printvertraging was geweest
  const printsVoorLoad = elTrage.contentWindow.prints.length;
  imgTrage.listeners.load.forEach((fn) => fn());
  await new Promise((r) => setTimeout(r, 40));
  check("print: de printdialoog wacht een nog ladende afbeelding af en print daarna",
    [printsVoorLoad, elTrage.contentWindow.prints.length], [0, 1]);
  const elCompleet = mkPrintEnv([{ complete: true }]);
  exportPdfPrinten();
  elCompleet.contentWindow.pdfPagedScriptMislukt();
  elCompleet.onload();
  await new Promise((r) => setTimeout(r, 40));
  check("print: complete afbeeldingen laten de printdialoog direct door (alleen de stylingvertraging)",
    elCompleet.contentWindow.prints.length, 1);
  const elDubbel = mkPrintEnv([{ complete: true }]);
  exportPdfPrinten();
  elDubbel.contentWindow.pdfPagedScriptMislukt();
  elDubbel.onload(); elDubbel.onload(); // about:blank-slag én documentload
  await new Promise((r) => setTimeout(r, 40));
  check("print: dubbel load-event drukt precies één keer af",
    elDubbel.contentWindow.prints.length, 1);
  const imgKapotte = { complete: false, listeners: {}, addEventListener(ev, fn) { (this.listeners[ev] ||= []).push(fn); } };
  const elKapot = mkPrintEnv([imgKapotte]);
  exportPdfPrinten();
  elKapot.contentWindow.pdfPagedScriptMislukt();
  elKapot.onload();
  imgKapotte.listeners.error.forEach((fn) => fn()); // gebroken plaatje: tóch door
  await new Promise((r) => setTimeout(r, 40));
  check("print: een gebroken afbeelding (error) houdt de printdialoog niet vast",
    elKapot.contentWindow.prints.length, 1);
  const elNooit = mkPrintEnv([{ complete: false, addEventListener: noop }]);
  exportPdfPrinten();
  elNooit.contentWindow.pdfPagedScriptMislukt();
  elNooit.onload(); // geen enkel load-/error-event: de cap van 3 s moet redden
  await new Promise((r) => setTimeout(r, 360));
  check("print: een afbeelding die nooit laadt, houdt de printdialoog niet langer dan de cap van 3 s",
    elNooit.contentWindow.prints.length, 1);
  sandbox.document.createElement = oorsprPrint; // stub-fabriek terugzetten
  setLastMarkdown("");
  {
    // (a) elke console-oproep in app.js begint met het app-prefix. De teller
    // is expliciet: vijf foutpaden (genereren, verversen van KEV/EPSS, jsPDF,
    // html2canvas, docx) en die vijf moeten stuk voor stuk het prefix dragen.
    const foutLogs = src.match(/console\.error\("[^"]*"/g) || [];
    check("console: elk foutpad draagt het Advisory Writer-prefix", [
      foutLogs.length,
      foutLogs.every((m) => m.startsWith('console.error("Advisory Writer:')),
    ], [5, true]);

    // (b) het labelveld mag ontbreken zonder dat de init van de app kraakt.
    check("histLabel: ontbreekt het veld, dan kraakt de bedrading niet", [
      src.includes("if (histLabelInput) {"),
    ], [true]);

    // (c) EPSS-arraytak: de modeldatum uit de respons belandt in de cache,
    //     zodat de regel in Technische Details haar kan tonen.
    check("EPSS-arraytak: modeldatum uit de respons wordt bewaard", [
      src.includes("date: e.date || null"),
    ], [true]);
  }

  // --- 29. Harde timeout op uitgaande calls + URL-schema stroomschema -----
  // Twee kleine robuustheidsuitbreidingen. (a) fetchJson heeft nu een harde
  // bovengrens per poging: een hangende verbinding (promise die nooit uit
  // Holt) mocht de genereerbeurt anders oneindig laten wachten. De timeout
  // is noRetry: een poging van dertig seconden zonder respons wordt niet
  // binnen enkele seconden plotseling wel beantwoord. (b) Het
  // stroomschemaveld aanvaardt alleen http(s), een relatieve URL en
  // data:image; "javascript:..." of "blob:" is vrijwel altijd een plakfout
  // en laat de beeldregel vallen in plaats van een kapot beeld in pre-
  // view, print en export te slepen.
  {
    const origFetch29 = sandbox.fetch;

    // (a) hangende verbinding: de fetch-promise holt nooit uit
    let pogingen29 = 0;
    sandbox.fetch = async () => { pogingen29++; return new Promise(() => {}); };
    const rT = await fetchJson("https://hangt", { tries: 3, baseDelay: 1, timeoutMs: 50 })
      .then(() => ["geen fout", pogingen29], (e) => [e.message, pogingen29]);
    check("timeout: een hangende verbinding geeft op na timeoutMs (noRetry, één poging)",
      [/timeout/.test(rT[0]), rT[1]], [true, 1]);

    // (b) snelle respons: normaal resultaat, de wekker-timer doet niet mee
    sandbox.fetch = async () => ({ ok: true, json: async () => ({ snel: 1 }) });
    const rS = await fetchJson("https://snel", { tries: 1, baseDelay: 1, timeoutMs: 5000 });
    check("timeout: een snelle respons levert gewoon het resultaat op",
      rS.snel, 1);

    // (c) timeoutMs 0 schakelt de grens uit (gedrag als voor de uitbreiding)
    const rN = await fetchJson("https://nul", { tries: 1, baseDelay: 1, timeoutMs: 0 })
      .then(() => "ok", () => "fout");
    check("timeout: timeoutMs 0 laat de grens geheel buiten spel",
      rN, "ok");

    // (d) de standaard van dertig seconden staat als constante in de bron,
    //     zodat KEV-feed (meerdere MB) en NVD eronder passen
    check("timeout: standaard van 30 s als constante in app.js",
      /const FETCH_TIMEOUT_MS = 30000;/.test(src), true);

    // (d2) Het annulerende pad. De sandbox kent geen AbortSignal (het is een
    // Node-globaal, geen JS-intrinsiek), dus zonder stub draait hier de
    // terugval-wedloop. Deze twee checks zetten een minimale AbortSignal in
    // de context en bewijzen dat het timeoutsignaal dan meegaat met het
    // verzoek, en dat een afgaand timeoutsignaal de timeoutfout oplevert in
    // plaats van de AbortError (dus zonder retry en met dezelfde melding).
    const origAbortSignal = sandbox.AbortSignal;
    let tijdSignaal29 = null;
    let gezienSignaal29 = null;
    sandbox.AbortSignal = {
      timeout: () => (tijdSignaal29 = { aborted: false }),
      any: (arr) => ({ gecombineerd: arr }),
    };
    sandbox.fetch = async (url, opts) => { gezienSignaal29 = opts && opts.signal; return { ok: true, json: async () => ({ ok: 1 }) }; };
    await fetchJson("https://abort", { tries: 1, timeoutMs: 1000 });
    check("timeout: met AbortSignal.timeout gaat het annulerende signaal mee naar fetch",
      gezienSignaal29 === tijdSignaal29, true);
    let abortPogingen29 = 0;
    sandbox.fetch = async () => {
      abortPogingen29++;
      tijdSignaal29.aborted = true; // alsof de harde grens afliep
      const e = new Error("aborted"); e.name = "AbortError"; throw e;
    };
    const rAbort29 = await fetchJson("https://abort2", { tries: 3, baseDelay: 1, timeoutMs: 1000 })
      .then(() => ["geen fout", abortPogingen29], (e) => [e.message, abortPogingen29, !!e.noRetry]);
    check("timeout: een afgaand timeoutsignaal geeft de timeoutfout zonder retry",
      [/timeout/.test(rAbort29[0]), rAbort29[1], rAbort29[2]], [true, 1, true]);
    // Kan de omgeving een aanroepersignaal niet combineren (AbortSignal.any
    // ontbreekt), dan moet het signaal van de aanroeper het winnen en blijft
    // de wedloop staan: een afbreekbare achtergrondrun mag niet stilzwijgend
    // onafbreekbaar worden.
    let gezienSignaal29b = "niets";
    sandbox.AbortSignal = { timeout: () => ({ aborted: false }) };
    sandbox.fetch = async (url, opts) => { gezienSignaal29b = opts && opts.signal; return { ok: true, json: async () => ({}) }; };
    await fetchJson("https://abort3", { tries: 1, timeoutMs: 1000, signal: "AANROEPER" });
    check("timeout: zonder AbortSignal.any wint het signaal van de aanroeper (afbreekbaarheid blijft)",
      gezienSignaal29b, "AANROEPER");
    // Breekt de omgeving zelf af met een DOMException "TimeoutError" (het
    // gedrag van AbortSignal.timeout), dan moet de melding de Nederlandse
    // timeouttekst zijn en niet de Engelse DOMException-tekst, en zonder retry.
    let timeoutPogingen29 = 0;
    sandbox.AbortSignal = { timeout: () => ({ aborted: false }) };
    sandbox.fetch = async () => {
      timeoutPogingen29++;
      const e = new Error("signal timed out"); e.name = "TimeoutError"; throw e;
    };
    const rTimeout29 = await fetchJson("https://abort4", { tries: 3, baseDelay: 1, timeoutMs: 1000 })
      .then(() => ["geen fout", timeoutPogingen29], (e) => [e.message, timeoutPogingen29, !!e.noRetry]);
    check("timeout: een TimeoutError van de omgeving wordt de eigen timeoutfout zonder retry",
      [/geen respons binnen/.test(rTimeout29[0]), rTimeout29[1], rTimeout29[2]], [true, 1, true]);
    sandbox.AbortSignal = origAbortSignal;

    sandbox.fetch = origFetch29;

    // (e) stroomschema: toegestane en geweigerde schema's
    const stroomTest = (v) => { cachedStub("#stroomschema").value = v; return stroomRegelTekst(); };
    check("stroomschema: http(s), relatief en data:image toegestaan",
      [stroomTest("https://x.nl/stroom.png"), stroomTest("stroom.png"),
       stroomTest("/img/plaatje.png"), stroomTest("data:image/png;base64,AAAA")],
      ["![Stroomschema](https://x.nl/stroom.png)", "![Stroomschema](stroom.png)",
       "![Stroomschema](/img/plaatje.png)", "![Stroomschema](data:image/png;base64,AAAA)"]);
    check("stroomschema: verrassende schema's laten de beeldregel vallen",
      [stroomTest("javascript:alert(1)"), stroomTest("blob:https://x.nl/abc"),
       stroomTest("ftp://x.nl/a.png"), stroomTest("![Proces](blob:https://x.nl/abc)")],
      ["", "", "", ""]);
    cachedStub("#stroomschema").value = ""; // stub-hygiene
  }

  // --- 30. Gebundeld NVD-ophalen (cveIds) ---------------------------------
  // Eén verzoek per chunk van maximaal NVD_BATCH_MAX nummers in plaats van
  // één per nummer: acht nummers kosten één call in plaats van acht plus de
  // rate-limit-vertraging. Alles wat de bundelrespons niet teruggeeft of als
  // de hele bundelcall faalt, krijgt de oude route-per-nummer (NVD-individueel
  // en de CVE Program-backstop daarachter), dus de uitvalsemantiek is gelijk
  // gebleven. De generate()-checks hieronder draaien met verse caches en
  // tellen de NVD-calls per beurt.
  {
    const origFetch30 = sandbox.fetch;

    // (a) fetchNvdBatch zelf: één verzoek, Map per nummer
    const giengeUrls30 = [];
    sandbox.fetch = async (url) => {
      giengeUrls30.push(String(url));
      return { ok: true, json: async () => ({ vulnerabilities: [
        { cve: { id: "CVE-2026-4001" } }, { cve: { id: "CVE-2026-4002" } },
      ] }) };
    };
    const bundel30 = await fetchNvdBatch(["CVE-2026-4001", "CVE-2026-4002"]);
    check("fetchNvdBatch: één verzoek met cveIds= en de hele lijst",
      [giengeUrls30.length, giengeUrls30[0].includes("cveIds=CVE-2026-4001,CVE-2026-4002")], [1, true]);
    check("fetchNvdBatch: Map met de opgehaalde nummers, gesleuteld op id",
      [...bundel30.keys()], ["CVE-2026-4001", "CVE-2026-4002"]);

    // (b) volledige beurt met drie verse nummers: één gebundeld verzoek,
    //     wél de per-nummer-voltoormeldingen en de normale eindmelding
    let nvd30 = 0;
    sandbox.fetch = async (url) => {
      if (url.includes("services.nvd")) {
        nvd30++;
        const lijst = decodeURIComponent(
          url.includes("cveIds=") ? url.split("cveIds=")[1] : url.split("cveId=")[1]
        ).split(",");
        return { ok: true, json: async () => ({ vulnerabilities: lijst.map((id) => ({ cve: { id, descriptions: [{ lang: "en", value: "d" }] } })) }) };
      }
      return { ok: true, text: async () => "", json: async () => ({}) };
    };
    clearCveCache();
    cachedStub("#cve-input").value = "CVE-2026-5001, CVE-2026-5002, CVE-2026-5003";
    await generate();
    check("bundeling: drie verse nummers kosten één NVD-verzoek",
      nvd30, 1);
    check("bundeling: alle drie nummers komen in de advisory (volledige bestanden)",
      [getAdvisories().map((c) => c.id), getAdvisories().every((c) => c._source === "NVD" && !c._fetchFailed)],
      [["CVE-2026-5001", "CVE-2026-5002", "CVE-2026-5003"], true]);

    // (c) nummer dat de bundel niet teruggeeft: terugval op de route per
    //     nummer, met de CVE Program-backstop daarachter
    let nvd30b = 0, losse30 = 0;
    sandbox.fetch = async (url) => {
      if (url.includes("services.nvd")) {
        nvd30b++;
        if (url.includes("cveIds=")) {
          return { ok: true, json: async () => ({ vulnerabilities: [{ cve: { id: "CVE-2026-5001", descriptions: [{ lang: "en", value: "b" }] } }] }) };
        }
        losse30++;
        // NVD kent dit nummer individueel ook niet. De 404 is permanent en
        // mag géén retries krijgen (fetchJson: noRetry op 4xx), vandaar dat
        // losse30 hier op één blijft staan; 5xx wordt wél drie keer
        // geprobeerd (zie de bundelcall hieronder en sectie 11).
        return { ok: false, status: 404 };
      }
      return { ok: true, text: async () => "", json: async () => ({
        cveMetadata: { state: "PUBLISHED" },
        containers: { cna: { descriptions: [{ lang: "en", value: "cna" }] } },
      }) };
    };
    clearCveCache();
    cachedStub("#cve-input").value = "CVE-2026-5001, CVE-2026-5009";
    await generate();
    check("bundeling: ontbrekend nummer krijgt de route-per-nummer (CVE Program erachter)",
      [nvd30b, losse30,
       getAdvisories().map((c) => c.id).join(","),
       getAdvisories().some((c) => c._source === "CVE Program API")],
      [2, 1, "CVE-2026-5001,CVE-2026-5009", true]);

    // (d) bundelcall faalt volledig (503): alles valt terug op de route per
    //     nummer en de advisory wordt tóch gebouwd. De 503 wordt door
    //     fetchJson driemaal geprobeerd vóór de bundel als mislukt geldt.
    let nvd30c = 0;
    sandbox.fetch = async (url) => {
      if (url.includes("services.nvd")) {
        nvd30c++;
        if (url.includes("cveIds=")) return { ok: false, status: 503 };
        const id = decodeURIComponent(url.split("cveId=")[1]);
        return { ok: true, json: async () => ({ vulnerabilities: [{ cve: { id, descriptions: [{ lang: "en", value: "d" }] } }] }) };
      }
      return { ok: true, text: async () => "", json: async () => ({}) };
    };
    clearCveCache();
    cachedStub("#cve-input").value = "CVE-2026-5001, CVE-2026-5002";
    // De mislukte bundelcall logt nu één console-waarschuwing
    // (voorheen spoorloos). Opvangen in plaats van wegzwijgen: de warn is
    // hier de testverwachting, de vm-console gaat zolang op stils.
    const origConsole30 = sandbox.console;
    const warns30 = [];
    sandbox.console = { log: noop, warn: (...a) => warns30.push(a.join(" ")), error: noop };
    await generate();
    sandbox.console = origConsole30;
    check("bundeling: mislukte bundelcall (503) valt terug op route-per-nummer",
      [nvd30c, getAdvisories().length, getAdvisories().every((c) => !c._fetchFailed)], [5, 2, true]);
    check("bundeling: de mislukte bundelcall logt één waarschuwing met app-prefix",
      [warns30.length, warns30[0].startsWith("Advisory Writer: gebundelde NVD-call mislukt"), warns30[0].includes("503")],
      [1, true, true]);

    // (e) het chunkplafond staat als constante in de bron: 20 nummers per
    //     verzoek, ruim binnen de 100 die de API toestaat en binnen de
    //     30-seconds-respons voor tienduizenden tekens per record
    check("bundeling: chunkplafond van 20 nummers als constante",
      NVD_BATCH_MAX, 20);

    sandbox.fetch = origFetch30;
    setAdvisories([]); // stub-hygiëne: geen rest-advisories naar latere secties
  }

  // ---------- 31. Klembord: kopieerknop zonder Clipboard-API ----------
  // De Clipboard-API bestaat alleen in beveiligde context (https/localhost).
  // Drie toestanden, dynamisch afgedwongen via de klikhandler die app.js op
  // de kopieerknop-stub registreerde: geen navigator.clipboard (vroeger een
  // ongevangen TypeError zonder feedback), een werkende writeText, en een
  // writeText die gooit (permissie geweigerd).
  {
    const origNav31 = sandbox.navigator;
    const klikKopieer = async () => {
      const h = cachedStub("#copy-btn").listeners.click || [];
      await h[h.length - 1]();
    };
    // (a) geen Clipboard-API: verzorgde foutmelding, geen crash
    statusWrites.length = 0;
    sandbox.navigator = {};
    let gekraakt = false;
    try { await klikKopieer(); } catch { gekraakt = true; }
    check("klembord: ontbrekende Clipboard-API crasht de klik niet",
      gekraakt, false);
    check("klembord: ontbrekende Clipboard-API geeft een foutmelding",
      statusWrites[statusWrites.length - 1].includes("Kopiëren mislukt: klembord niet beschikbaar"), true);
    // (b) werkende Clipboard-API: normale succesroute
    statusWrites.length = 0;
    sandbox.navigator = { clipboard: { writeText: async () => {} } };
    await klikKopieer();
    check("klembord: beschreven Clipboard-API kopieert en meldt succes",
      statusWrites[statusWrites.length - 1].includes("Markdown gekopieerd naar klembord"), true);
    // (c) writeText gooit (permissie geweigerd): dezelfde verzorgde melding
    statusWrites.length = 0;
    sandbox.navigator = { clipboard: { writeText: async () => { throw new Error("denied"); } } };
    await klikKopieer();
    check("klembord: geweigerde writeText geeft dezelfde foutmelding",
      statusWrites[statusWrites.length - 1].includes("Kopiëren mislukt"), true);
    sandbox.navigator = origNav31;
  }

  // --- 32. Uitval-cooldown: KEV en EPSS proberen opnieuw na vijf minuten ---
  // Een uitval op de KEV-feed of de EPSS-API was voorheen sessielijm -
  // de hele browsersessie lang vielen de regels weg, ook bij genereren tien
  // minuten later. Nu geldt een afkoelperiode van vijf minuten (lui
  // gecontroleerd bij binnenkomst van de loader). Dynamisch afgedwongen: uitval,
  // direct nog géén nieuwe poging, cooldown kunstmatig verlopen (testhaak),
  // daarna wél een poging die slaagt. NB: de EPSS-loader probeert zelf twee keer
  // per beurt (fetchJson tries: 2), dus de eerste mislukte beurt kost twee
  // fetches; de KEV-feed probeert één keer.
  {
    resetKevState();
    sandbox.sessionStorage.clear();
    let kevP32 = 0;
    sandbox.fetch = async () => { kevP32++; throw new Error("geen netwerk"); };
    await loadKev();
    await loadKev(); // direct daarna: binnen de cooldown, geen tweede poging
    check("cooldown: KEV-uitval wordt binnen de afkoelperiode niet meteen opnieuw geprobeerd",
      [kevP32, kevState().failed], [1, true]);
    kevKoelUit(); // alsof de vijf minuten verstreken zijn
    sandbox.fetch = async () => { kevP32++; return { ok: true, json: async () => ({ vulnerabilities: [{ cveID: "CVE-2026-KEV32" }] }) }; };
    await loadKev();
    check("cooldown: na verloop van de KEV-afkoelperiode wordt wéér geprobeerd (en lukt het)",
      [kevP32, kevState()], [2, { map: 1, failed: false }]);

    clearEpssCache();
    let epssP32 = 0;
    sandbox.fetch = async () => { epssP32++; throw new Error("geen netwerk"); };
    await laadEpss(["CVE-2026-3201"]);
    await laadEpss(["CVE-2026-3201"]); // binnen de cooldown: geen nieuwe poging
    check("cooldown: EPSS-uitval wordt binnen de afkoelperiode niet opnieuw geprobeerd",
      epssP32, 2); // twee pogingen: de fetchJson-retry binnen één beurt
    epssKoelUit();
    sandbox.fetch = async () => { epssP32++; return { ok: true, json: async () => ({ data: [{ cve: "CVE-2026-3201", epss: "0.3", percentile: "0.8", date: "2026-11-21" }] }) }; };
    await laadEpss(["CVE-2026-3201"]);
    check("cooldown: na verloop van de EPSS-afkoelperiode laadt de kans alsnog",
      [epssP32, epssInfo({ id: "CVE-2026-3201" }).score], [3, 0.3]);

    // De twee afkoelperiodes staan als constanten in de bron, zodat de
    // koelkte niet per ongeluk op nul (geen cooldown) of een uur belandt.
    check("cooldown: beide afkoelperiodes van vijf minuten als constante",
      [/const KEV_RETRY_MS = 5 \* 60 \* 1000;/.test(src),
       /const EPSS_RETRY_MS = 5 \* 60 \* 1000;/.test(src)], [true, true]);
  }

  // --- 33. Compacte geschiedenis- en staatsherstelrecords -----------------
  // Geschiedenis en staatsherstel bewaarden de volledige NVD-records: met
  // acht regels van drie CVE's kon dat honderden kilobytes tot een paar MB
  // worden (van de 5 MB LocalStorage). compactAdvisory houdt alleen over wat
  // buildMarkdown en renderCveCards nodig hebben, met referenties gekapt op
  // de zes die de advisory zelf toont. De checks: de sleutellijst, de
  // referentiekap met voorkeursvolgorde, de beschrijvingsreductie, het
  // sneuvelen van analytische ruis, de mislukte-stub- en _descEdit-routes,
  // idempotente hercompactie, identieke buildMarkdown-output vóór en ná
  // compactie, en het dynamische pad via de geschiedenis-JSON (state
  // gebruikt dezelfde compactAdvisory-helper).
  {
    const grootCve = {
      id: "CVE-2026-9001",
      published: "2026-11-02T10:00Z",
      vulnStatus: "Analyzed",
      descriptions: [
        { lang: "nl", value: "NL" },
        { lang: "en", value: "EN" },
        { lang: "fr", value: "FR" },
      ],
      references: [
        { url: "https://x/1" }, { url: "https://x/2" }, { url: "https://x/3" },
        { url: "https://x/4" }, { url: "https://x/5", tags: ["Patch"] },
        { url: "https://x/6" }, { url: "https://x/7", tags: ["Vendor Advisory"] },
        { url: "https://x/8" },
      ],
      metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 7.5, baseSeverity: "HIGH", vectorString: "V" } }] },
      weaknesses: [{ description: [{ value: "CWE-59" }] }],
      affected: [{ affectedData: [{ vendor: "v", product: "nginx", versions: [{ status: "affected", lessThan: "1.31.9" }] }] }],
      configurations: { nodes: [] },
      cisaExploitAdd: "2026-11-09",
      cisaActionDue: "2026-11-12",
      _source: "NVD",
      // Ruis die de bouwer en de kaart nooit lezen: moet eruit.
      dateModified: "2026-11-20",
      evaluations: [{ evaluator: "nvd@nist", lastModified: "x" }],
      sourceIdentifier: "cna@vuldb.com",
      tags: ["candidate"],
    };
    const compact = compactAdvisory(grootCve);
    check("compact: alleen de sleutels die bouwer en kaart nodig hebben",
      Object.keys(compact),
      ["id", "descriptions", "references", "metrics", "weaknesses", "affected",
       "configurations", "published", "vulnStatus", "cisaExploitAdd", "cisaActionDue", "_source"]);
    // Configurations zijn het grootste deel van een NVD-record; de bouwer en
    // de kaart lezen alleen de criteria. De rest (matchCriteriaId, vulnerable,
    // versie-bereiken) is ballast in de 5 MB van LocalStorage.
    const cfgGroot = { nodes: [{ operator: "OR", negate: false, cpeMatch: [
      { vulnerable: true, criteria: "cpe:2.3:a:f5:nginx:1.31.8:*:*:*:*:*:*:*", matchCriteriaId: "ABC-1", versionStartIncluding: "0" },
      { vulnerable: false, criteria: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*", matchCriteriaId: "ABC-2" },
    ], children: [{ operator: "AND", cpeMatch: [{ vulnerable: true, criteria: "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*", matchCriteriaId: "ABC-3" }] }] }] };
    check("compact: configurations gereduceerd tot de criteria-boom",
      compactConfigurations(cfgGroot),
      { nodes: [{ cpeMatch: [{ criteria: "cpe:2.3:a:f5:nginx:1.31.8:*:*:*:*:*:*:*" }, { criteria: "cpe:2.3:o:linux:linux_kernel:*:*:*:*:*:*:*:*" }],
        children: [{ cpeMatch: [{ criteria: "cpe:2.3:a:x:y:1:*:*:*:*:*:*:*" }] }] }] });
    check("compact: configurations-compactie is idempotent",
      JSON.stringify(compactConfigurations(compactConfigurations(cfgGroot))),
      JSON.stringify(compactConfigurations(cfgGroot)));
    // De producten uit de compacte configurations blijven leesbaar voor
    // extractProducts (die splitst de criteria op ":").
    check("compact: extractProducts werkt nog op de compacte configurations",
      extractProducts({ configurations: compactConfigurations(cfgGroot) }),
      ["f5 nginx", "linux linux_kernel", "x y"]);
    check("compact: referenties gekapt op zes met Vendor Advisory en Patch eerst",
      [compact.references.length, compact.references.map((r) => r.url).slice(0, 2)],
      [6, ["https://x/7", "https://x/5"]]);
    check("compact: beschrijvingen gereduceerd tot eerste plus Engelse",
      compact.descriptions.map((d) => d.lang), ["nl", "en"]);
    check("compact: analytische ruis (dateModified, evaluations, tags) vervallen",
      ["dateModified" in compact, "evaluations" in compact, "tags" in compact, "sourceIdentifier" in compact],
      [false, false, false, false]);
    check("compact: mislukte-stub blijft een kale { id, _fetchFailed }",
      compactAdvisory({ id: "CVE-2026-9002", _fetchFailed: true, id2: "x" }),
      { id: "CVE-2026-9002", _fetchFailed: true });
    check("compact: handmatige beschrijving (_descEdit) blijft bewaard",
      compactAdvisory({ id: "CVE-2026-9003", descriptions: [{ lang: "en", value: "e" }], _descEdit: "Eigen tekst" })._descEdit,
      "Eigen tekst");
    check("compact: hercompactie van een compact record is een no-op",
      JSON.stringify(compactAdvisory(compact)), JSON.stringify(compact));
    // De metrics zijn na de configuratie-ingreep het grootste veld: elke CVE
    // droeg alle CVSS-varianten met de volledige cvssData. Alleen de velden
    // die collectCvss/overallSeverity/pickMetric lezen blijven over; de vorm
    // blijft de NVD-vorm en niet-cvssMetric-sleutels (ssvcV203, waar
    // parseSsvc op zoekt) blijven onaangeroerd.
    const ruisMetrics = {
      cvssMetricV31: [{
        type: "Primary", source: "nvd@nist.gov",
        cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", attackVector: "NETWORK", baseScoreX: 1 },
        exploitabilityScore: 3.9, impactScore: 5.9,
      }],
      ssvcV203: [{ ssvcData: { options: [{ exploitation: "active" }] } }],
    };
    const compactRuim = compactAdvisory({ id: "CVE-2026-9100", metrics: ruisMetrics });
    check("compact: metrics houden alleen de gelezen velden over",
      [Object.keys(compactRuim.metrics.cvssMetricV31[0].cvssData).sort(),
       "exploitabilityScore" in compactRuim.metrics.cvssMetricV31[0],
       JSON.stringify(compactRuim.metrics.ssvcV203)],
      [["baseScore", "baseSeverity", "vectorString"], false, JSON.stringify(ruisMetrics.ssvcV203)]);
    check("compact: metrics-compactie is idempotent",
      JSON.stringify(compactAdvisory({ id: "CVE-2026-9100", metrics: compactRuim.metrics }).metrics),
      JSON.stringify(compactRuim.metrics));
    check("compact: de gecompacteerde metrics geven dezelfde ernst en vector",
      [maxSeverity([{ id: "x", metrics: compactRuim.metrics }]),
       impactFromCvss([{ id: "x", metrics: compactRuim.metrics }], "p").includes("remote code execution")],
      ["CRITICAL", true]);
    // De kern van de belofte: een advisory van compacte records is byte voor
    // byte hetzelfde als van de volledige records (alleen opslag compacter).
    setAdvisories([grootCve]);
    const mdVol = buildMarkdown();
    setAdvisories([compact]);
    const mdCompact = buildMarkdown();
    check("compact: buildMarkdown levert identieke advisory vóór en ná compactie",
      mdCompact === mdVol, true);
    setAdvisories([]);
    // Dynamisch pad geschiedenis: wat er in LocalStorage belandt, is compact.
    setAdvisories([grootCve]);
    setLastMarkdown("compact-geschiedenis-1");
    historyPush();
    const opgeslagenCve = historyRead()[0].advisories[0];
    check("compact: geschiedenisregel bewaart het compacte record (geen ruis, max 6 refs)",
      ["dateModified" in opgeslagenCve, "evaluations" in opgeslagenCve,
       opgeslagenCve.references.length, opgeslagenCve.id],
      [false, false, 6, "CVE-2026-9001"]);
    // En een tweede push (ander markdown, dus geen dedup): die compacteert
    // het al compacte record opnieuw — de inhoud blijft identiek en de
    // opslag groeit niet verder. saveState gebruikt exact dezelfde helper.
    setLastMarkdown("compact-geschiedenis-2");
    historyPush();
    check("compact: herhaald opslaan van een compact record blijft identiek",
      JSON.stringify(historyRead()[0].advisories), JSON.stringify(historyRead()[1].advisories));
    setAdvisories([]);
    setLastMarkdown("");
  }

  // --- 34. Nitjes-ronde: gedeelde escape, veldgeheugen-cache, a11y --------
  // Vier kleine afwerkingen, elk vastgezet: (a) mdToHtml kent geen eigen
  // escape-variant meer maar gebruikt escHtml (de enige HTML-escape van de
  // app), (b) het veldgeheugen houdt een in-memory kopie zodat typen niet
  // per toetsaanslag de hele JSON herleest en -parse, (c) de aria-live-
  // statusbalk krijgt tijdens meldingsbursts tijdelijk aria-busy,
  // zodat een schermlezer alleen de definitieve melding voorleest, en
  // (d) de lazy stroomschema-<img> wordt in sectie 24 (deel 2) op de
  // volledige tag gecheckt.
  {
    // (a) gedeelde escape: escHtml escaped dubbele quotes, de oude interne
    // esc van mdToHtml niet - als de output &quot; bevat, draait escHtml.
    check("escape: mdToHtml escapeert via de gedeelde escHtml (ook \" )",
      [mdToHtml('hij "zij"').includes("&quot;"), mdToHtml("a<b").includes("&lt;b")],
      [true, true]);
    // (b) veldgeheugen: de input-handler van initFieldMemory schrijft via
    // de in-memory kop, maar write-through blijft: de JSON in localStorage
    // is na élke wijziging actueel.
    cachedStub("#meldpunt").value = "CERT-Meldpunt";
    cachedStub("#meldpunt").listeners.input[0]();
    check("veldgeheugen: typen schrijft via de in-memory kop direct door naar localStorage",
      JSON.parse(sandbox.localStorage.getItem("advisory-writer:velden-v1")).meldpunt,
      "CERT-Meldpunt");
    check("veldgeheugen: één in-memory exemplaar als bron (cache + write-through)",
      [/let veldenCache = null;/.test(src), /function veldenLezen/.test(src),
       /function veldenSchrijven/.test(src)], [true, true, true]);
    // (c) aria-busy-throttle: een LOSSEN melding wordt niet onderdrukt (er
    // valt niets te bundelen); pas een tweede melding binnen het venster zet
    // de vlag. Na de meldingsstilte van 400 ms (40 ms op de TIJD_SCHAAL;
    // hier 60 ms wachten) valt de vlag weg en is de uiteindelijke melding
    // weer voorleesbaar. Eerst een eventuele lopende burst laten aflopen,
    // anders is de eerste meting afhankelijk van wat eerdere secties deden.
    await new Promise((r) => setTimeout(r, 60));
    cachedStub("#status").removeAttribute("aria-busy");
    setStatus("tussenmelding 1");
    const eersteBusy = cachedStub("#status").attrs["aria-busy"];
    setStatus("tussenmelding 2");
    const tweedeBusy = cachedStub("#status").attrs["aria-busy"];
    check("a11y: een losse melding blijft voorleesbaar, een tweede binnen de burst zet aria-busy",
      [eersteBusy, tweedeBusy], [undefined, "true"]);
    await new Promise((r) => setTimeout(r, 60)); // de debounce van 400 ms verloopt (geschaald)
    check("a11y: na meldingsstilte verdwijnt aria-busy en staat de definitieve melding",
      [cachedStub("#status").attrs["aria-busy"], cachedStub("#status").textContent],
      [undefined, "tussenmelding 2"]);
    // (c2) Foutstaat: de kleur zat als inline style in app.js (#f87171 naast
    // de vormgeving in style.css). Nu zet setStatus een klasse en woont de
    // kleur in de stylesheet; de check borgt beide kanten, inclusief het
    // verdwijnen van de inline stijl.
    cachedStub("#status").classLog.length = 0;
    setStatus("gaat mis", true);
    const alsFout34 = cachedStub("#status").classLog.slice();
    setStatus("gaat goed");
    check("status: foutstaat via de klasse 'error', niet via een inline kleur",
      [alsFout34.some(([op, c]) => op === "add" && c === "error"),
       cachedStub("#status").classLog.some(([op, c]) => op === "remove" && c === "error"),
       /\.status\.error\s*\{[^}]*color:/.test(cssSrc),
       /statusEl\.style\.color/.test(src)],
      [true, true, true, false]);
    // (e) Prestatieronde: vier paden die per toetsaanslag of per klik werk
    // deden dat niets veranderde. Elk is een broncheck, want het verschil zit
    // in de bedrading en niet in de uitkomst.
    check("prestaties: kaart-invoer gaat via de debounce, niet direct naar refreshOutput",
      /c\._descEdit = e\.target\.value;\s*\n\s*queueRefresh\(\);/.test(src), true);
    check("prestaties: een ongewijzigde staat wordt niet opnieuw weggeschreven",
      /if \(json === laatsteStateJson\) return;/.test(src), true);
    check("prestaties: input en change schrijven niet twee keer dezelfde veldwaarde",
      /if \(vorigeVeldwaarde\.has\(el\.id\) && vorigeVeldwaarde\.get\(el\.id\) === v\) return;/.test(src), true);
    check("cache: alleen een NVD-uitkomst wordt gecachet, de CNA-terugval niet",
      /if \(cve\._source === "NVD"\) cveCacheSet\(cveId, cve\);/.test(src), true);
    check("geschiedenis: het tijdstempel volgt de interfacetaal",
      /new Intl\.DateTimeFormat\(uiTaal\(\) === "en" \? "en-GB" : "nl-NL"/.test(src), true);
    check("print: het afdrukdocument declareert de taal van de brief",
      /<html lang="\$\{briefTaal\(\)\}"/.test(src), true);
    check("retry: de zichtbaarheid van de knop is als testhaak uitleesbaar",
      typeof api.retryKnopVisible, "function");
  }

  // ---------- 36. Parallel KEV + EPSS na de CVE-fase -------------------------
  {
    // Voorheen liepen loadKev en laadEpss na elkaar: de wachttijd van de
    // trage KEV-feed (meerdere MB) telde op bij die van EPSS. Bewijs van de
    // paralleliteit is de startvolgorde: de EPSS-call moet al gelanceerd
    // zijn terwijl de (bewust trage) KEV-feed nog loopt. Deterministisch:
    // beide fetches starten in dezelfde synchrone tick, dus de volgorde is
    // geen race maar een feitelijke gebeurtenissenlijst.
    const origFetch36 = sandbox.fetch;
    const gebeurtenissen = [];
    resetKevState();
    clearEpssCache();
    clearCveCache();
    sandbox.sessionStorage.clear();
    sandbox.fetch = async (url) => {
      if (url.includes("services.nvd")) {
        return { ok: true, json: async () => ({ vulnerabilities: [{ cve: { id: "CVE-2026-3601", descriptions: [{ lang: "en", value: "d" }] } }] }) };
      }
      if (url.includes("cisa.gov")) {
        gebeurtenissen.push("kev-start");
        await new Promise((r) => setTimeout(r, 60)); // de trage feed
        gebeurtenissen.push("kev-klaar");
        return { ok: true, json: async () => ({ vulnerabilities: [] }) };
      }
      if (url.includes("api.first.org")) {
        gebeurtenissen.push("epss-start");
        return { ok: true, json: async () => ({ data: [{ cve: "CVE-2026-3601", epss: 0.2, percentile: 0.9, date: "2026-11-25" }] }) };
      }
      return { ok: true, text: async () => "", json: async () => ({}) };
    };
    cachedStub("#cve-input").value = "CVE-2026-3601";
    await generate();
    check("parallel: EPSS-start vóór KEV-klaar (loaders lopen gelijktijdig)",
      [gebeurtenissen.indexOf("kev-start") >= 0, gebeurtenissen.indexOf("epss-start") < gebeurtenissen.indexOf("kev-klaar")],
      [true, true]);
    check("parallel: beide resultaten komen alsnog volledig in de advisory",
      [getAdvisories().map((c) => c.id), kevState(), epssInfo({ id: "CVE-2026-3601" }).score],
      [["CVE-2026-3601"], { map: 0, failed: false }, 0.2]);
    check("bron: géén sequentiële await-loadKev meer vóór de EPSS-fase",
      [/await Promise\.all\(achtergrond\);/.test(src), !/await loadKev\(\);\s*\/\/ EPSS/.test(src)],
      [true, true]);
    sandbox.fetch = origFetch36;
  }

  // ---------- 37. Zichtbare stroomschema-weigering --------------------------
  // Een geweigerd URL-schema liet de beeldregel woordloos vallen. Nu meldt
  // de statusbalk de weigering: helper stroomWaarschuwing (puur, direct
  // testbaar) plus toonmomenten in refreshOutput en de afsluitende
  // generatiemelding. De herstelbevestiging klinkt precies één keer.
  {
    // (a) helper: leeg veld en toegestane schema's melden niets
    const stroomTest37 = (v) => { cachedStub("#stroomschema").value = v; return stroomWaarschuwing(); };
    check("stroomschema-weigering: leeg veld en toegestane schema's leveren niets op",
      [stroomTest37(""), stroomTest37("https://x.nl/a.png"), stroomTest37("/img/p.png"), stroomTest37("data:image/png;base64,AAAA")],
      [null, null, null, null]);
    // (b) helper: geweigerd schema noemt schema én URL
    const wBlob = stroomTest37("blob:https://intranet/x.png");
    check("stroomschema-weigering: geweigerd schema noemt schema en URL",
      [wBlob.startsWith("Stroomschema-URL geweigerd (blob:)"), wBlob.includes("blob:https://intranet/x.png")],
      [true, true]);
    // (c) volledige notatie: het binnenschema wordt gemeld, beeldregel valt
    // (let op: geen haakjes in het testschema — [^)]* in de blokregex loopt
    // daar anders over heen en telt de invoer als kale tekst)
    const wJs = stroomTest37("![Proces](javascript:alert)");
    check("stroomschema-weigering: volledige notatie meldt het binnenschema",
      [wJs.startsWith("Stroomschema-URL geweigerd (javascript:)"), stroomRegelTekst()],
      [true, ""]);

    // (d) statusbalk: toonStroomStatus toont de actieve weigering en na
    // herstel één keer een bevestiging, daarna volgt er geen meer
    stroomTest37("ftp://x.nl/a.png");
    statusWrites.length = 0;
    toonStroomStatus();
    check("stroomschema-weigering: de actieve weigering verschijnt in de statusbalk",
      statusWrites[statusWrites.length - 1].includes("Stroomschema-URL geweigerd (ftp:)"), true);
    stroomTest37("https://x.nl/a.png");
    toonStroomStatus();
    toonStroomStatus(); // tweede keer: geen herhaling van de bevestiging
    check("stroomschema-weigering: herstel bevestigt precies één keer, daarna stil",
      statusWrites.filter((w) => w.includes("weer geaccepteerd")).length, 1);

    // (e) dynamisch: een generatiebeurt met een geweigerd veld sluit af met
    // de weigering achter de Klaar-melding (die is het stuk dat blijft staan)
    const origFetch37 = sandbox.fetch;
    clearCveCache();
    sandbox.fetch = async (url) => {
      if (url.includes("services.nvd")) {
        return { ok: true, json: async () => ({ vulnerabilities: [{ cve: { id: "CVE-2026-3701", descriptions: [{ lang: "en", value: "d" }] } }] }) };
      }
      return { ok: true, text: async () => "", json: async () => ({}) };
    };
    stroomTest37("blob:https://intranet/plaatje.png");
    cachedStub("#cve-input").value = "CVE-2026-3701";
    statusWrites.length = 0;
    await generate();
    check("stroomschema-weigering: afsluitende generatiemelding bevat de weigering",
      [statusWrites[statusWrites.length - 1].startsWith("Klaar."),
       statusWrites[statusWrites.length - 1].includes("Stroomschema-URL geweigerd (blob:) —")],
      [true, true]);
    sandbox.fetch = origFetch37;

    // (f) bedrading: beide toonmomenten staan in de bron geworteld
    check("stroomschema-weigering: refreshOutput en de afsluitende melding zijn bedraad",
      [/toonStroomStatus\(\);/.test(src), /const stroomDeel = stroomWaarschuwing\(\);/.test(src)],
      [true, true]);
    cachedStub("#stroomschema").value = ""; // stub-hygiëne
  }

  // ---------- 38. Deellink-basis op file:// --------------------------------
  // location.origin is op een bestand-URL het letterlijke "null", waardoor
  // elke gedeelde link met "null/" begon. De handler bouwt de basis nu uit
  // het eigen adres (zonder oude query/hash) als er geen echte origin is;
  // op http(s) blijft origin+pathname byte-voor-byte zoals voorheen.
  {
    const origLoc38 = sandbox.location;
    const origNav38 = sandbox.navigator;
    const opgehaald38 = [];
    sandbox.navigator = { clipboard: { writeText: async (t) => { opgehaald38.push(t); } } };
    cachedStub("#cve-input").value = "CVE-2026-3801";
    // (a) http(s): vertrouwde origin+pathname-vorm, exact als voorheen
    sandbox.location = { origin: "http://localhost:8080", pathname: "/index.html", href: "http://localhost:8080/index.html?x=1" };
    await cachedStub("#share-btn").listeners.click[0]();
    check("deellink: http-origin blijft origin+pathname als basis, cve erachter gezet",
      opgehaald38[0], "http://localhost:8080/index.html?cve=CVE-2026-3801");
    // (b) file://: origin is het letterlijke "null" — geen null-voorvoegsel
    // meer en de oude query en hash van het eigen adres vallen weg
    sandbox.location = { origin: "null", pathname: "/", href: "file:///home/p/index.html?cve=CVE-2026-1111#top" };
    statusWrites.length = 0;
    await cachedStub("#share-btn").listeners.click[0]();
    check("deellink: file-null-origineel wordt een bruikbaar eigen adres zonder oude query",
      [opgehaald38[1], statusWrites[statusWrites.length - 1]],
      ["file:///home/p/index.html?cve=CVE-2026-3801", "Deellink gekopieerd: file:///home/p/index.html?cve=CVE-2026-3801"]);
    // (c) bedrading: de null-origineel-tak staat in de bron
    check("bron: deellink valt bij een null-origin terug op het eigen adres",
      /location\.origin === "null"[\s\S]{0,200}location\.href\.split\(/.test(src), true);
    sandbox.location = origLoc38;
    sandbox.navigator = origNav38;
  }

  // ---------- 39. Retry-knop na uitval -------------------------------------
  // Na een beurt met een zachte uitval verschijnt "Probeer opnieuw" onder de
  // statusbalk. De knop draait een volledige generatie én heft de KEV/EPSS-
  // cooldown op; een gewone genereerknop respecteert die cooldown juist.
  {
    // (a) bedrading: de knop staat in index.html en is initieel verborgen
    check("retry: knop in index.html met title en initieel verborgen",
      [/id="retry-btn"[^>]*class="secondary hidden"/.test(htmlSrc),
       /title="[^"]*opnieuw[^"]*"/.test(htmlSrc.match(/id="retry-btn"[^>]*/)[0])],
      [true, true]);

    const origFetch39 = sandbox.fetch;
    resetKevState(); clearEpssCache(); clearCveCache();
    sandbox.sessionStorage.clear();
    cachedStub("#stroomschema").value = "";
    let nNvd39 = 0, nKev39 = 0, kevStaatAan39 = false;
    sandbox.fetch = async (url) => {
      if (url.includes("services.nvd")) {
        nNvd39 += 1;
        return { ok: true, json: async () => ({ vulnerabilities: [{ cve: { id: "CVE-2026-3901", descriptions: [{ lang: "en", value: "d" }] } }] }) };
      }
      if (url.includes("cisa.gov")) {
        nKev39 += 1;
        if (!kevStaatAan39) throw new Error("kev-stub uit");
        return { ok: true, json: async () => ({ vulnerabilities: [] }) };
      }
      if (url.includes("api.first.org")) return { ok: true, json: async () => ({ data: [] }) };
      return { ok: true, text: async () => "", json: async () => ({}) };
    };
    const retryStub = cachedStub("#retry-btn");
    cachedStub("#cve-input").value = "CVE-2026-3901";

    // beurt 1: KEV-uitval → knop verschijnt (eerst add, dan remove "hidden")
    retryStub.classLog.length = 0;
    await generate();
    check("retry: KEV-uitval laat de knop na de beurt verschijnen",
      [nKev39, kevState(), retryStub.classLog],
      [1, { map: null, failed: true }, [["add", "hidden"], ["remove", "hidden"]]]);

    // beurt 2: gewone generatie respecteert de cooldown → géén KEV-poging,
    // en het geslaagde nummer komt uit de cache → géén nieuwe NVD-call
    await generate();
    check("retry: gewone generatie respecteert de cooldown en de CVE-cache",
      [nKev39, nNvd39, retryStub.classLog.at(-1)],
      [1, 1, ["remove", "hidden"]]);

    // beurt 3: klik op retry → cooldown opgeheven, KEV probeert opnieuw
    // (nog steeds uit), de NVD-cache blijft onaangeroerd
    await retryStub.listeners.click[0]();
    check("retry: klik heft de KEV-cooldown op en hergebruikt de CVE-cache",
      [nKev39, nNvd39, retryStub.classLog.at(-1)],
      [2, 1, ["remove", "hidden"]]);

    // beurt 4: retry-klik met herstelbare KEV-feed → geen uitval meer,
    // knop verdwijnt weer (laatste classList-op is add "hidden")
    kevStaatAan39 = true;
    await retryStub.listeners.click[0]();
    check("retry: geslaagde beurt verbergt de knop weer",
      [nKev39, kevState(), retryStub.classLog.at(-1)],
      [3, { map: 0, failed: false }, ["add", "hidden"]]);

    // (f) bedrading in de bron: toonmoment aan de uitkomst gekoppeld en de
    // klikhandler reset de cooldown-vlaggen expliciet
    check("bron: toonmoment en cooldown-reset in de retry-handler",
      [/toonRetryKnop\(failed\.length > 0 \|\| kevFailed \|\| epssFailed \|\| !!stroomDeel\);/.test(src),
       /if \(kevFailed\) \{ kevFailed = false; kevFailedAt = 0; \}/.test(src)],
      [true, true]);

    sandbox.fetch = origFetch39;
  }

  // ---------- 51. Sneltoets Ctrl/Cmd+Enter en de README-splitsing ----------
  // Twee afwerkingen uit de verbeterlijst: V7 (de belangrijkste actie van de
  // app vraagt geen muis meer) en V8 (README.md van 75 kB naar docs/). Beide
  // zijn bron- én gedragschecks, want het verschil zit in de bedrading.
  {
    // (a) V7: de handler hangt op document en vuurt alleen op Ctrl/Cmd+Enter
    const kd = (sandbox.document.listeners.keydown || []);
    check("sneltoets: één keydown-handler op document", kd.length, 1);

    const origFetch51 = sandbox.fetch;
    resetKevState(); clearEpssCache(); clearCveCache();
    sandbox.sessionStorage.clear();
    let nNvd51 = 0;
    sandbox.fetch = async (url) => {
      if (url.includes("services.nvd")) {
        nNvd51++;
        return { ok: true, json: async () => ({ vulnerabilities: [{ cve: { id: "CVE-2026-5101", descriptions: [{ lang: "en", value: "d" }] } }] }) };
      }
      if (url.includes("cisa.gov")) return { ok: true, json: async () => ({ vulnerabilities: [] }) };
      if (url.includes("api.first.org")) return { ok: true, json: async () => ({ data: [] }) };
      return { ok: true, text: async () => "", json: async () => ({}) };
    };
    cachedStub("#cve-input").value = "CVE-2026-5101";
    cachedStub("#stroomschema").value = "";

    // Enter zonder modifier: geen generatie
    let voor51 = 0;
    kd[0]({ ctrlKey: false, metaKey: false, key: "Enter", preventDefault: () => { voor51++; } });
    await new Promise((r) => setTimeout(r, 30));
    check("sneltoets: Enter zonder Ctrl/Cmd genereert niet",
      [nNvd51, voor51], [0, 0]);

    // Ctrl+Enter: generatie start en de standaardactie wordt tegengehouden
    let tegen51 = 0;
    kd[0]({ ctrlKey: true, metaKey: false, key: "Enter", preventDefault: () => { tegen51++; } });
    await new Promise((r) => setTimeout(r, 60));
    check("sneltoets: Ctrl+Enter genereert en houdt de standaardactie tegen",
      [nNvd51 > 0, tegen51, getAdvisories().map((c) => c.id)],
      [true, 1, ["CVE-2026-5101"]]);

    // Cmd+Enter (macOS) doet hetzelfde, en een lopende generatie blokkeert
    // de toets in plaats van een tweede run te starten.
    cachedStub("#fetch-btn").disabled = true;
    let tegen51b = 0;
    kd[0]({ ctrlKey: false, metaKey: true, key: "Enter", preventDefault: () => { tegen51b++; } });
    await new Promise((r) => setTimeout(r, 30));
    cachedStub("#fetch-btn").disabled = false;
    check("sneltoets: een lopende generatie laat de toets niets doen",
      tegen51b, 0);
    sandbox.fetch = origFetch51;

    // (b) V8: README.md is gesplitst; docs/ bevat de vijf onderwerpen en
    // README houdt alleen inleiding, Gebruik, de index en Bestanden.
    const fs51 = require("fs");
    const pad51 = require("path");
    const wortel51 = pad51.join(__dirname, "..");
    const lees51 = (rel) => fs51.readFileSync(pad51.join(wortel51, rel), "utf8");
    const readme51 = lees51("README.md");
    const docs51 = ["gebruik", "databronnen", "export", "beveiliging", "ontwikkeling"];
    const koppen51 = readme51.split("\n").filter((r) => r.startsWith("## ")).map((r) => r.slice(3).trim());
    check("README: alleen Gebruik, Documentatie en Bestanden als secties",
      koppen51, ["Gebruik", "Documentatie", "Bestanden"]);
    check("README: onder de 20 kB na de splitsing",
      [fs51.statSync(pad51.join(wortel51, "README.md")).size < 20000,
       fs51.statSync(pad51.join(wortel51, "README.md")).size > 3000],
      [true, true]);
    check("README: de index linkt alle vijf docs-bestanden",
      docs51.map((d) => readme51.includes(`docs/${d}.md`)),
      [true, true, true, true, true]);
    check("docs: elk bestand bestaat, begint met een kop en linkt terug",
      docs51.map((d) => {
        const t = lees51(`docs/${d}.md`);
        return t.startsWith("# ") && t.includes("../README.md") && t.length > 500;
      }),
      [true, true, true, true, true]);
    // De verhuizing is tekstverplaatsing: elke sectiekop staat in precies één
    // bestand. De vijf bestanden samen bevatten de oorspronkelijke
    // tweeëntwintig secties (4 gebruik + 6 databronnen + 5 export +
    // 2 beveiliging + 5 ontwikkeling) plus de later toegevoegde Word-export.
    const alleKoppen51 = docs51.flatMap((d) =>
      lees51(`docs/${d}.md`).split("\n").filter((r) => r.startsWith("## ")).map((r) => r.slice(3).trim()));
    check("docs: de verhuisde secties staan elk precies één keer",
      [alleKoppen51.length, new Set(alleKoppen51).size], [23, 23]);
    check("docs: de zwaarste onderwerpen staan in hun eigen bestand",
      [lees51("docs/export.md").includes("## paged.js in de printdialoog"),
       lees51("docs/databronnen.md").includes("## Datapipelines"),
       lees51("docs/beveiliging.md").includes("## Beveiliging (CSP, SRI en linkvalidatie)")],
      [true, true, true]);
  }

  // ---------- 52. Verbeterronde V1, V3, V4, V5 en V6 ----------------------
  // Vijf punten uit de verbeterlijst, elk met het gedrag dat ze beloven:
  // de KEV-lijst in localStorage met 24 u TTL (V1), nummer en versie in de
  // deellink (V3), herschreven formuleringen in de merkercontrole (V4), een
  // JSON-export van de CVE-gegevens (V5) en een melding wanneer een
  // afbeelding de plaatjeswacht niet haalt (V6).
  {
    // (a) V1: opslagplaats, sleutel en TTL in de bron.
    check("KEV-cache: localStorage, nieuwe sleutel en een TTL van 24 uur",
      [/const KEV_CACHE_KEY = "advisory-writer:kev-v2";/.test(src),
       /const KEV_TTL_MS = 24 \* 60 \* 60 \* 1000;/.test(src),
       /localStorage\.setItem\(KEV_CACHE_KEY/.test(src),
       /sessionStorage\.setItem\(KEV_CACHE_KEY/.test(src)],
      [true, true, true, false]);
    // Dynamisch: een geslaagde laadbeurt schrijft de compacte vorm
    // ([id, datum]) weg, en clearKevCache haalt hem er weer uit.
    resetKevState();
    const origFetch52 = sandbox.fetch;
    sandbox.fetch = async () => ({ ok: true, json: async () => ({ vulnerabilities: [{ cveID: "CVE-2026-5201", dateAdded: "2026-02-02" }] }) });
    await loadKev();
    const bewaard52 = JSON.parse(sandbox.localStorage.getItem("advisory-writer:kev-v2"));
    check("KEV-cache: de geladen feed staat compact in localStorage",
      [Array.isArray(bewaard52.entries), bewaard52.entries[0]],
      [true, ["CVE-2026-5201", "2026-02-02"]]);
    clearKevCache();
    check("KEV-cache: wissen haalt de sleutel weg en zet de toestand terug",
      [sandbox.localStorage.getItem("advisory-writer:kev-v2"), kevState()],
      [null, { map: null, failed: false }]);
    sandbox.fetch = origFetch52;

    // (b) V3: de deellink draagt nummer en versie mee, en de app leest ze.
    const origLoc52 = sandbox.location;
    const origNav52 = sandbox.navigator;
    const urls52 = [];
    sandbox.navigator = { clipboard: { writeText: async (t) => { urls52.push(t); } } };
    sandbox.location = { origin: "http://localhost:8080", pathname: "/index.html", href: "http://localhost:8080/index.html" };
    cachedStub("#cve-input").value = "CVE-2026-5201";
    cachedStub("#advisory-ref").value = "ADV-2026-052";
    cachedStub("#advisory-versie").value = "1.2";
    await cachedStub("#share-btn").listeners.click[0]();
    check("deellink: nummer en versie reizen mee in de URL",
      urls52[0], "http://localhost:8080/index.html?cve=CVE-2026-5201&ref=ADV-2026-052&versie=1.2");
    cachedStub("#advisory-versie").value = "1.0";
    cachedStub("#advisory-ref").value = "";
    await cachedStub("#share-btn").listeners.click[0]();
    check("deellink: de standaardversie en een leeg nummer blijven weg",
      urls52[1], "http://localhost:8080/index.html?cve=CVE-2026-5201");
    check("deellink: de app leest ref en versie uit de URL",
      [/urlParams\.get\("ref"\)/.test(src), /urlParams\.get\("versie"\)/.test(src)],
      [true, true]);
    sandbox.location = origLoc52;
    sandbox.navigator = origNav52;

    // (c) V4: de merkercontrole accepteert herschreven formuleringen en
    // telt een ontkenning niet als bevestiging.
    check("controle: bevatEenVan is hoofdletterongevoelig en stript de ontkenning",
      [bevatEenVan("Wordt ACTIEF GEËXPLOITEERD", CONTROLE_ALTERNATIEVEN.kevActief),
       bevatEenVan("Er is geen actief misbruik gemeld", CONTROLE_ALTERNATIEVEN.kevActief, CONTROLE_ALTERNATIEVEN.kevGeen)],
      [true, false]);
    setAdvisories([{ id: "CVE-2026-5202" }]);
    setKevMap(new Map([["CVE-2026-5202", { cveID: "CVE-2026-5202", dateAdded: "2026-01-01" }]]));
    cachedStub("#impact").value = "i";
    cachedStub("#handelingsperspectieven").value = "h";
    cachedStub("#stroomschema").value = "";
    cachedStub("#advisory-ref").value = "";
    cachedStub("#advisory-versie").value = "1.0";
    setLastMarkdown("Deze kwetsbaarheid wordt actief geëxploiteerd.");
    check("controle: een herschreven misbruikzin geldt als vermelding",
      controleerAdvisory().fouten.some((f) => f.includes("actief misbruik")), false);
    setLastMarkdown("Er is geen actief misbruik gemeld.");
    check("controle: een ontkenning geldt niet als bevestiging",
      controleerAdvisory().fouten.some((f) => f.includes("actief misbruik")), true);
    resetKevState();
    setAdvisories([]);
    setLastMarkdown("");

    // (d) V5: de JSON-exportknop staat in de pagina en is bedraad.
    check("JSON-export: knop in index.html en handler in app.js",
      [/id="json-btn"/.test(htmlSrc),
       /gegenereerd: new Date\(\)\.toISOString\(\)/.test(src),
       /a\.download = `\$\{bestandsBasis\(\)\}\.json`/.test(src)],
      [true, true, true]);
    check("JSON-export: de knop is in beide talen vertaald",
      [!!T("knop.json"), !!UI_TEKSTEN.en["knop.json"]], [true, true]);

    // (e) V6: de plaatjeswacht meldt een verstreken cap in plaats van hem
    // stil te laten passeren.
    check("plaatjeswacht: de helper geeft 'klaar' of 'traag' terug en beide routes melden het",
      [/resolve\("klaar"\)/.test(src), /resolve\("traag"\)/.test(src),
       /pdf\.print-plaatje-traag/.test(src), /pdf\.h2c-plaatje-traag/.test(src)],
      [true, true, true, true]);
    check("plaatjeswacht: zonder beelden meteen klaar",
      await wachtOpPlaatjes({ images: [] }), "klaar");
    check("plaatjeswacht: een beeld dat niet laadt levert 'traag'",
      await wachtOpPlaatjes({ images: [{ complete: false, addEventListener: noop }] }, 20), "traag");

    // --- 53. Word-export (.docx) -----------------------------------------
    // Het pakket wordt door de app zelf samengesteld: een store-only ZIP met
    // zeven XML-delen. De checks volgen de keten van onderaf — CRC32, UTF-8,
    // de ZIP-boekhouding, de XML-escaping, de markdown-ontleding — en lezen
    // het archief daarna terug met een eigen centrale-map-parser. Dat laatste
    // is de belangrijkste: het bewijst dat de offsets, de lengtes en de
    // CRC's kloppen, wat een ZIP-lezer als Word als eerste controleert.
    check("docx: crc32 geeft de bekende waarde voor '123456789'",
      crc32(utf8Bytes("123456789")), 0xcbf43926);
    check("docx: utf8Bytes codeert ASCII, twee-, drie- en vier-byte tekens",
      [[...utf8Bytes("A")], [...utf8Bytes("é")], [...utf8Bytes("€")], utf8Bytes("😀").length],
      [[65], [0xc3, 0xa9], [0xe2, 0x82, 0xac], 4]);
    check("docx: xmlEsc escapet de vijf tekens en gooit stuurtekens weg",
      xmlEsc("a&b<c>d\"e\u0007f"), "a&amp;b&lt;c&gt;d&quot;ef");
    check("docx: mdKaal maakt van een beeld 'bijschrift: url' en van een koppeling 'tekst (url)'",
      mdKaal("![Stroom](https://x/y.png) en [docs](https://z/d)"),
      "Stroom: https://x/y.png en docs (https://z/d)");
    check("docx: docxRuns splitst vet en code in eigen runs",
      docxRuns("a **vet** b `code` c"),
      [{ tekst: "a " }, { tekst: "vet", vet: true }, { tekst: " b " },
        { tekst: "code", code: true }, { tekst: " c" }]);
    // Koppelingen: een markdown-link wordt een run met een url, en een kale
    // URL in de lopende tekst ook. Zonder dat tweede geval bleven de
    // referentielijst en de distributeurtrackers platte tekst.
    check("docx: docxRuns markeert een markdown-link als koppeling",
      docxRuns("zie [docs](https://z/d)"),
      [{ tekst: "zie " }, { tekst: "docs", url: "https://z/d" }]);
    check("docx: docxRuns markeert een kale URL als koppeling",
      docxRuns("https://a.b/c"),
      [{ tekst: "https://a.b/c", url: "https://a.b/c" }]);
    check("docx: docxRuns laat een URL in een codeblok met rust",
      docxRuns("`https://a.b/c`"),
      [{ tekst: "https://a.b/c", code: true }]);
    // Cursief: één asterisk, precies zoals mdToHtml het leest. Zonder deze tak
    // kwam de standaarddisclaimer (volledig cursief) als letterlijke
    // sterretjes in het Word-document terecht.
    check("docx: docxRuns maakt van *cursief* een cursieve run",
      docxRuns("a *cur* b"),
      [{ tekst: "a " }, { tekst: "cur", cursief: true }, { tekst: " b" }]);
    // Genest: de CVSS-toelichting bij een oudere CVE is
    // *Let op: **9.8 (Kritiek)***. Eén gecombineerde regex at daar de eerste
    // asterisk van het vetpaar op en liet losse sterretjes achter; de
    // merktekens in twee passes houden de vlaggen apart en voegen ze bij het
    // uitpakken samen (let op de sleutelorde: die telt mee in de vergelijking).
    check("docx: docxRuns houdt vet binnen cursief als twee vlaggen",
      docxRuns("*Let op: **9.8 (Kritiek)***"),
      [{ tekst: "Let op: ", cursief: true },
        { tekst: "9.8 (Kritiek)", cursief: true, vet: true }]);

    const md53 = "# Kop een\n\nAlinea met **vet** en `code`.\n\n- punt een\n- punt twee\n\n" +
      "| CVE | CVSS |\n| --- | --- |\n| CVE-2026-5301 | 9.8 |\n\n![Stroom](https://x/y.png)\n";
    const docx53 = buildDocx(md53);
    // Store-only: de bestandsinhoud staat letterlijk in de bytestroom, dus
    // een latin1-lezing volstaat om de XML terug te vinden.
    const alsTekst53 = Array.from(docx53, (b) => String.fromCharCode(b)).join("");
    check("docx: buildDocx levert een ZIP met de lokale-kop-handtekening",
      [[...docx53.slice(0, 4)], ArrayBuffer.isView(docx53), docx53.length > 0],
      [[0x50, 0x4b, 0x03, 0x04], true, true]);
    check("docx: de document-XML bevat kop, opsomming, tabel en het beeld als bijschrift",
      [/w:pStyle w:val="Kop1"/.test(alsTekst53),
       /<w:numPr><w:ilvl w:val="0"\/><w:numId w:val="1"\/><\/w:numPr>/.test(alsTekst53),
       /<w:tbl>/.test(alsTekst53),
       alsTekst53.includes("CVE-2026-5301"),
       // Het bijschrift staat nu als losse run vóór de koppeling, dus de
       // aaneengesloten tekst bestaat niet meer: "Stroom: " en de URL zijn
       // twee w:t-elementen met een w:hyperlink ertussen.
       alsTekst53.includes("Stroom: ") && alsTekst53.includes("https://x/y.png"),
       /<w:b\/><\/w:rPr><w:t xml:space="preserve">vet<\/w:t>/.test(alsTekst53)],
      [true, true, true, true, true, true]);
    // De koppeling heeft twee helften nodig: een w:hyperlink met een r:id in
    // het document en een Relationship met TargetMode="External" in
    // document.xml.rels. Ontbreekt de tweede, dan wijst de id nergens heen en
    // toont Word platte tekst.
    // Het prefix r moet op het document-element gedeclareerd zijn. Zonder die
    // declaratie is de XML niet welgevormd en weigert Word het hele bestand
    // ("No namespace defined for r"), ook al kloppen de hyperlink en de
    // relatie verder. Dit is de check die die fout had moeten vangen: de
    // hyperlink-check hieronder keek alleen naar het element zelf.
    check("docx: het document-element declareert de r-namespace voor r:id",
      /<w:document[^>]*xmlns:r="http:\/\/schemas\.openxmlformats\.org\/officeDocument\/2006\/relationships"/.test(alsTekst53),
      true);
    check("docx: de URL staat als w:hyperlink met een relatie-id in het document",
      /<w:hyperlink r:id="rId3" w:history="1"><w:r><w:rPr><w:rStyle w:val="Hyperlink"\/><\/w:rPr><w:t xml:space="preserve">https:\/\/x\/y\.png<\/w:t><\/w:r><\/w:hyperlink>/.test(alsTekst53),
      true);
    check("docx: de relatie voor die id staat als externe hyperlink in het relatiebestand",
      /<Relationship Id="rId3" Type="http:\/\/schemas\.openxmlformats\.org\/officeDocument\/2006\/relationships\/hyperlink" Target="https:\/\/x\/y\.png" TargetMode="External"\/>/.test(alsTekst53),
      true);
    check("docx: de tekenstijl Hyperlink bestaat, zodat een link ook zichtbaar is",
      /<w:style w:type="character" w:styleId="Hyperlink">/.test(alsTekst53), true);
    // Cursief in de XML: <w:i/> op de run, en gestapeld met <w:b/> als de run
    // beide is. Dit is de controle die de oorspronkelijke fout had moeten
    // vangen: de sterretjes stonden letterlijk in de tekst omdat er geen
    // cursieve tak bestond.
    const docxCursief = Array.from(buildDocx("*cursief* en *Let op: **9.8***\n"),
      (b) => String.fromCharCode(b)).join("");
    check("docx: cursief wordt <w:i/> en vet binnen cursief wordt <w:b/><w:i/>",
      [/<w:i\/><\/w:rPr><w:t xml:space="preserve">cursief<\/w:t>/.test(docxCursief),
        /<w:b\/><w:i\/><\/w:rPr><w:t xml:space="preserve">9\.8<\/w:t>/.test(docxCursief),
        !docxCursief.includes("preserve\">*cursief")],
      [true, true, true]);
    check("docx: de sectie-instellingen staan als laatste kind van de body",
      alsTekst53.includes("</w:sectPr></w:body></w:document>"), true);

    // De underscorevorm. Die werd door geen van de drie renderers herkend:
    // de preview, de tekstexports en het Word-document kenden alleen de
    // asterisk. De woordgrens is het tweede deel van de check: een
    // underscore midden in een woord is een naam en geen opmaak, dus
    // "snake_case" mag niet half schuin worden.
    check("markdown: _cursief_ en __vet__ worden ook herkend, snake_case blijft heel",
      [/<em>cursief<\/em>/.test(mdToHtml("_cursief_ en __vet__")),
        /<strong>vet<\/strong>/.test(mdToHtml("_cursief_ en __vet__")),
        mdToHtml("snake_case_naam").includes("snake_case_naam"),
        !/<em>/.test(mdToHtml("snake_case_naam"))],
      [true, true, true, true]);
    check("docx: de underscorevorm levert dezelfde runs als de asteriskvorm",
      docxRuns("_cursief_ en __vet__"),
      [{ tekst: "cursief", cursief: true }, { tekst: " en " }, { tekst: "vet", vet: true }]);
    check("mdKaal: underscore-opmaak valt weg, een naam met underscores blijft staan",
      [mdKaal("_cursief_ en __vet__"), mdKaal("snake_case_naam")],
      ["cursief en vet", "snake_case_naam"]);

    // Het archief teruglezen via de centrale map: dezelfde weg die een
    // ZIP-lezer neemt, en de enige controle die de boekhouding echt dekt.
    const lees53 = (bytes) => {
      const u16 = (o) => bytes[o] | (bytes[o + 1] << 8);
      const u32 = (o) => (bytes[o] | (bytes[o + 1] << 8) | (bytes[o + 2] << 16) | (bytes[o + 3] << 24)) >>> 0;
      const eocd = bytes.length - 22;
      const aantal = u16(eocd + 10);
      let p = u32(eocd + 16);
      const uit = [];
      for (let i = 0; i < aantal; i++) {
        const naamLen = u16(p + 28);
        const extraLen = u16(p + 30);
        const commentLen = u16(p + 32);
        const crc = u32(p + 16);
        const lengte = u32(p + 24);
        const lokaal = u32(p + 42);
        const naam = String.fromCharCode(...bytes.slice(p + 46, p + 46 + naamLen));
        const start = lokaal + 30 + u16(lokaal + 26) + u16(lokaal + 28);
        const data = bytes.slice(start, start + lengte);
        uit.push({ naam, crcKlopt: crc32(data) === crc, lokaalOk: u32(lokaal) === 0x04034b50 });
        p += 46 + naamLen + extraLen + commentLen;
      }
      return uit;
    };
    const inhoud53 = lees53(docx53);
    check("docx: de centrale map noemt de acht delen in OPC-volgorde",
      inhoud53.map((e) => e.naam),
      ["[Content_Types].xml", "_rels/.rels", "word/document.xml",
        "word/_rels/document.xml.rels", "word/styles.xml", "word/numbering.xml",
        "docProps/core.xml", "docProps/app.xml"]);
    check("docx: elke entry heeft een lokale kop en een kloppende CRC",
      inhoud53.every((e) => e.lokaalOk && e.crcKlopt), true);
    check("docx: zipStore schrijft de opgegeven bestanden ongewijzigd terug",
      (() => {
        const bytes = zipStore([{ naam: "a.txt", data: utf8Bytes("hoi") }]);
        const terug = lees53(bytes);
        return [terug.length, terug[0].naam, terug[0].crcKlopt];
      })(), [1, "a.txt", true]);

    // De knop en de bedrading: staat hij in de pagina, is hij vertaald, en
    // levert een klik een statusmelding in plaats van een stille noop?
    check("docx: knop in index.html, handler in app.js, disabled in dezelfde route als de PDF-knoppen",
      [/id="docx-btn"/.test(htmlSrc), /docxBtn\.addEventListener\("click", exportDocx\)/.test(src),
       /if \(docxBtn\) docxBtn\.disabled = true;/.test(src),
       /a\.download = `\$\{bestandsBasis\(\)\}\.docx`/.test(src)],
      [true, true, true, true]);
    check("docx: de knop is in beide talen vertaald",
      [!!T("knop.docx"), !!UI_TEKSTEN.en["knop.docx"], !!T("docx.klaar"), !!UI_TEKSTEN.en["docx.fout"]],
      [true, true, true, true]);
    setAdvisories([]);
    setLastMarkdown("# Test\n\nEen alinea.\n");
    exportDocx();
    check("docx: een klik meldt het resultaat in de statusbalk",
      statusWrites[statusWrites.length - 1], T("docx.klaar"));
    const na53 = statusWrites.length;
    setLastMarkdown("");
    exportDocx();
    check("docx: zonder tekst gebeurt er niets",
      statusWrites.length, na53);
  }

})();

// Eén ouder-test voor dit bestand; zie registreerSuite in harness.js voor de
// TAP-registratie en de ondergrens-borg (vangt wegvallende secties; de
// twaalf secties 26 t/m 39 zitten daar ruimschoots boven).
registreerSuite("advisory-writer UI-suite (netwerk & meldingen)", 60, kantEnKlaar);