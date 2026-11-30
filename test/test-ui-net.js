/* UI-suite, deel 3 van 4: NETWERK & MELDINGEN (secties 26 t/m 39).
   Afbreekbare achtergrondverzoeken, de printdialoog-plaatjeswacht, de
   consistentieblokken, de fetch-timeout en stroomschemaschema's, de
   NVD-bundeling, klembord, uitval-cooldown, compactie, de nitjesronde,
   de parallelfase, de stroomschema-weigering, de deellink op file:// en
   de retry-knop. Zelfde sandbox en check-hulp als de kern (harness.js);
   wachttijden staan op de TIJD_SCHAAL-schaal (0,1): de app-timers van de
   printdialoog (250 ms styling, 3 s cap, 4 s watchdog) en van de
   aria-busy-debounce (400 ms) zijn in de wachttijden meegerekend. */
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
  // NB: sessieopslag expliciet leegmaken: eerdere secties (de generate-
  // runs) kunnen de KEV-feed al in sessionStorage hebben gezet, en die
  // cache doet loadKev de fetch overslaan - dan telt kevPogingen één te
  // laag. resetKevState zelf laat de sessiecaches bewust intact (het is
  // ook de testhaak voor de terugvalroutes), dus de wis is hier expliciet.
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
    // is expliciet: vier foutpaden (genereren, verversen van KEV/EPSS, jsPDF,
    // html2canvas) en die vier moeten stuk voor stuk het prefix dragen.
    const foutLogs = src.match(/console\.error\("[^"]*"/g) || [];
    check("console: elk foutpad draagt het Advisory Writer-prefix", [
      foutLogs.length,
      foutLogs.every((m) => m.startsWith('console.error("Advisory Writer:')),
    ], [4, true]);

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

})();

// Eén ouder-test voor dit bestand; zie registreerSuite in harness.js voor de
// TAP-registratie en de ondergrens-borg (vangt wegvallende secties; de
// twaalf secties 26 t/m 39 zitten daar ruimschoots boven).
registreerSuite("advisory-writer UI-suite (netwerk & meldingen)", 50, kantEnKlaar);