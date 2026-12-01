/* UI-suite, deel 1 van 4: KERN (secties 1-20).
   Pure logica en datafunnel: prioriteitsafleiding, CNA-normalisatie
   (CVE JSON 5.x), patchregels, KEV/SSVC-misbruikstatus, impactafleiding uit
   CVSS-vector, productopsomming en buildMarkdown-output (titel, patch-/
   misluktregels, CVSS-tabel, gegroepeerde referenties), tijdnotatie
   (Europe/Amsterdam), mislukt-ophalen-onderscheiding, CVE-status,
   CVE-invoervalidatie, NVD-rate-limit (cache-bewuste netwerkset), fetchJson
   (429 direct, 4xx permanent zonder retry, 5xx met retry), de CVE-fetchcache
   (incl. "Vers ophalen"), de geschiedenis (dedup, plafond, herstel,
   veldsnapshots), de voortgangsmelding/herkenningshint en de
   try/finally-knopsherstel in generate(), de a11y-attributen (aria-live
   statusbalk, aria-pressed tabs incl. klikgedrag, aria-labels,
   API-sleutelveld type="password" incl. veldstijl-regressiecheck in
   style.css), de mini-renderer mdToHtml (koppen, lijsten, tabellen,
   inline-opmaak, autolink, escaping, codeblok), de print-PDF-CSS
   (paginanummers en lopende kop via @page-margeboxen, koptekst-striping,
   iframe-opruiming via afterprint, favicon), de cosmetica
   (geschiedenisherstel zonder CVE-gegevens wist oude kaarten, de _cached-
   vlag blijft buiten de opslag-JSON terwijl _descEdit bewaard blijft, en
   het cache-toggle-label heeft geen inline style meer), de EPSS-exploitkans
   (respons-parsing, gebundelde en gecachete ophaal, "niet in model"-
   ontlasting, regeltekst met Nederlandse komma en weglaten bij mislukte
   ritten) en de distributeurtrackers (URL-vormen van de zevendelige vaste
   set incl. Alpine, skip/cap en het blok in de advisory).

   Gedeelde infrastructuur: harness.js. Overige delen: test-ui-export.js,
   test-ui-net.js en test-ui-taal.js. Sectienummers lopen door over alle
   vier de bestanden. */
"use strict";

const {
  noop, cachedStub, sandbox, src, htmlSrc, cssSrc, api, statusWrites, cvePatch,
  check, registreerSuite,
} = require("./harness.js");

const {
  maxSeverity, cveStatus, kevInfo, kevStatusText, parseSsvc, impactFromCvss,
  patchLine, extractProducts, extractCwes, discardedCveTokens, parseCveList, cleanCveToken, nvdStapMs,
  fetchJson, fetchCveProgram, benoemProducten, nowNl, buildMarkdown,
  groepeerReferenties, fetchCve, clearCveCache, netIndexen,
  historyPush, historyRead, historyRestore, historyDelete, historyClearAll,
  generate, mdToHtml,
  epssUitRespons, laadEpss, clearEpssCache, epssInfo, epssRegelTekst, distributeurRegels,
  setKevMap, setAdvisories, getAdvisories, setLastMarkdown,
} = api;

// Prioriteit op "automatisch" zetten (stub-waarde is leeg, en een lege
// prioriteit zou de titel onterecht "Belangrijke" maken).
cachedStub("#prioriteit-select").value = "auto";

const m = (score, sev) => ({
  metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: score, baseSeverity: sev, vectorString: "V" } }] },
});
// CVE's met echte vectorstringen (voor de impactafleiding)
const rce = { id: "CVE-1", metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 9.8, baseSeverity: "CRITICAL", vectorString: "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H" } }] } };
const lokaal = { id: "CVE-2", metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 7.8, baseSeverity: "HIGH", vectorString: "CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H" } }] } };
const geenVector = { id: "CVE-3", metrics: { cvssMetricV31: [{ type: "Primary", cvssData: { baseScore: 5, baseSeverity: "MEDIUM" } }] } };

// ---------- 1. maxSeverity: zwaarste over meerdere CVE's ----------
check("maxSeverity: eerste LAAG, tweede KRITIEK -> KRITIEK",
  maxSeverity([m(1, "LOW"), m(9.3, "CRITICAL")]), "CRITICAL");
check("maxSeverity: volgorde maakt niet uit",
  maxSeverity([m(9.3, "CRITICAL"), m(5, "MEDIUM"), m(7, "HIGH")]), "CRITICAL");
check("maxSeverity: lege lijst -> UNKNOWN", maxSeverity([]), "UNKNOWN");
check("maxSeverity: CVE zonder metrics genegeerd",
  maxSeverity([{}, m(4, "MEDIUM")]), "MEDIUM");

// ---------- 2. CVE Program API: normalisatie CVE JSON 5.x ----------
check("fetchCveProgram accepteert product én oud name-veld",
  /product:\s*block\.product\s*\|\|\s*block\.name/.test(src), true);
check("fetchCveProgram leest publicatiedatum uit cveMetadata",
  /cveMetadata\?\.datePublished/.test(src), true);
check("fetchCveProgram kiest cweId uit problemTypes",
  /d\.cweId\s*\|\|/.test(src), true);

// extractCwes: kaal CWE-nummer (NVD) én lange CNA-omschrijving
check("extractCwes: NVD-vorm 'CWE-394'",
  extractCwes({ weaknesses: [{ description: [{ value: "CWE-394" }] }] }), ["CWE-394"]);
check("extractCwes: CNA-vorm met lange omschrijving",
  extractCwes({ weaknesses: [{ description: [{ value: "CWE-59 Improper Link Resolution Before File Access" }] }] }), ["CWE-59"]);
check("extractCwes: NVD-CWE-noinfo valt weg",
  extractCwes({ weaknesses: [{ description: [{ value: "NVD-CWE-noinfo" }] }] }), []);

// extractProducts werkt op de genormaliseerde (NVD-)vorm
check("extractProducts vindt genormaliseerd product",
  extractProducts({ affected: [{ affectedData: [{ vendor: "F5", product: "nginx", versions: [{ status: "affected", lessThan: "1.31.9" }] }] }] }),
  ["F5 nginx < 1.31.9"]);

// ---------- 3. patchregel per CVE (product van het eigen CVE) ----------
const patchCve = (id, product, lessThan) => ({
  id, affected: [{ affectedData: [{ vendor: "v", product, versions: [{ status: "affected", lessThan }] }] }],
});
check("patchLine gebruikt eigen product, niet dat van het eerste CVE",
  patchLine(patchCve("CVE-2026-1", "nginx", "1.31.9"), "OpenSSH"),
  "CVE-2026-1: patch beschikbaar (nginx 1.31.9) \u2014 zie referenties.");
check("patchLine: lessThan '*' is geen patchversie",
  patchLine(patchCve("CVE-2026-2", "nginx", "*"), "nginx"), null);
check("patchLine: zonder eigen productnaam valt terug op titelproduct",
  patchLine(patchCve("CVE-2026-3", "*", "2.0"), "OpenSSH"),
  "CVE-2026-3: patch beschikbaar (OpenSSH 2.0) \u2014 zie referenties.");

// ---------- 4. KEV/SSVC-misbruikstatus ----------
check("kevInfo: cisaExploitAdd heeft voorrang en bevat actiefrist",
  kevInfo({ id: "CVE-1", cisaExploitAdd: "2026-11-09", cisaActionDue: "2026-11-12" }),
  { actief: true, sinds: "2026-11-09", actiefrist: "2026-11-12", bron: "CISA KEV" });
// NB: datumnotatie via toLocaleDateString kan per ICU-build/tijdzone iets
// verschillen, daarom op structuur getest en niet op de exacte maandnaam.
check("kevStatusText: opnamedatum én actiefrist in de tekst",
  /^Er is actief misbruik gemeld in de CISA KEV-catalogus \(CISA KEV, sinds \d+ \S+ 2026, actiefrist \d+ \S+ 2026\)\.$/
    .test(kevStatusText({ id: "CVE-1", cisaExploitAdd: "2026-11-09", cisaActionDue: "2026-11-12" })), true);

const ssvcCve = (exploitatie) => ({
  id: "CVE-S",
  metrics: { ssvcV203: [{ source: "CISA", ssvcData: { options: [{ exploitation: exploitatie }, { automatable: "no" }, { technicalImpact: "total" }] } }] },
});
check("parseSsvc leest de drie SSVC-opties uit de NVD-respons",
  parseSsvc(ssvcCve("active")), { exploitatie: "active", automatable: "no", technicalImpact: "total" });
check("kevInfo: SSVC 'active' -> actief, bron SSVC",
  kevInfo(ssvcCve("active")), { actief: true, sinds: null, actiefrist: null, bron: "SSVC (CISA)" });
check("kevInfo: SSVC 'poc' -> apart te melden als proof of concept",
  kevInfo(ssvcCve("poc")), { actief: false, poc: true, bron: "SSVC (CISA)" });
check("kevStatusText: PoC-tekst is geen melding van actief misbruik",
  /proof of concept/.test(kevStatusText(ssvcCve("poc"))), true);
check("kevInfo: SSVC 'none' -> geen actief misbruik",
  kevInfo(ssvcCve("none")), { actief: false, poc: false, bron: "SSVC (CISA)" });
check("kevInfo: geen enkele bron -> null (regel valt weg)",
  kevInfo({ id: "CVE-X" }), null);
check("kevStatusText zonder enige bron -> null",
  kevStatusText({ id: "CVE-X" }), null);

// KEV-feed als terugval (alleen aangesproken als de API niets levert)
setKevMap(new Map([["CVE-9", { cveID: "CVE-9", dateAdded: "2026-10-01" }]]));
check("kevInfo: terugval op de KEV-feed (opnamedatum uit feed)",
  kevInfo({ id: "CVE-9" }), { actief: true, sinds: "2026-10-01", actiefrist: null, bron: "CISA KEV" });
check("kevStatusText: feed geladen, CVE erin -> 'sinds <datum>'",
  /^Er is actief misbruik gemeld in de CISA KEV-catalogus \(CISA KEV, sinds \d+ \S+ 2026\)\.$/
    .test(kevStatusText({ id: "CVE-9" })), true);
check("kevInfo: feed geladen, CVE er niet in -> expliciet geen misbruik",
  kevInfo({ id: "CVE-99" }), { actief: false, poc: false, bron: "CISA KEV" });
setKevMap(null); // terug naar 'feed niet geladen' voor de resterende tests

// ---------- 5. impactafleiding uit de CVSS-vector ----------
check("impact: AV:N/PR:N/UI:N -> Remote Code Execution zonder rechten/interactie",
  /unauthenticated remote code execution/.test(impactFromCvss([rce], "nginx")), true);
check("impact: lokale privescaler AV:L/PR:L -> 'lokaal' en 'lage rechten'",
  [impactFromCvss([lokaal], "nginx").includes("lokaal op het systeem"),
   impactFromCvss([lokaal], "nginx").includes("met lage rechten")], [true, true]);
check("impact: geen vector -> neutrale tekst met productnaam",
  impactFromCvss([geenVector], "nginx").includes("overname van de getroffen nginx-dienst"), true);
check("impact: gebruikt de zwaarste CVE, niet de eerste",
  /unauthenticated remote code execution/.test(impactFromCvss([lokaal, rce], "nginx")), true);

// ---------- 6. productopsomming en tijdnotatie ----------
check("benoemProducten: lijstjes in looptekst", [
  benoemProducten(["OpenSSH"]),
  benoemProducten(["nginx", "OpenSSL"]),
  benoemProducten(["a", "b", "c"]),
  benoemProducten(["a", "b", "c", "d"]),
  benoemProducten([]),
], ["OpenSSH", "nginx en OpenSSL", "a, b en c", "a, b, c e.a.", null]);
// Titel/aankondiging noemen nu álle producten (buildMarkdown gebruikt
// productLijst = benoemProducten(...), niet langer alleen het eerste product).
// Sinds de tweetalige brief lopen titel en aankondiging via
// B("…", { …, product: productLijst }) in plaats van een template-literal;
// de boodschap van deze check (titel en aankondiging noemen de volledige
// productopsomming, niet alleen het eerste product) is dezelfde gebleven.
check("buildMarkdown gebruikt de productopsomming in titel en aankondiging",
  [/\{ kwets, product: productLijst \}/, /product: productLijst,/].every((re) => re.test(src)), true);
// nowNl: expliciete tijdzone-omzetting (Intl), niet de systeemtijdzone met
// een "(Europe/Amsterdam)"-label erbij. Format: DD-MM-YYYY HH:MM (Europe/Amsterdam)
check("nowNl: vast formaat DD-MM-YYYY HH:MM (Europe/Amsterdam)",
  /^\d{2}-\d{2}-\d{4} \d{2}:\d{2} \(Europe\/Amsterdam\)$/.test(nowNl()), true);
check("nowNl: gebruikt Intl met expliciete tijdzone",
  /timeZone:\s*"Europe\/Amsterdam"/.test(src), true);

// ---------- 6b. buildMarkdown: productopsomming en mislukte CVE's ----------
const gefaald = { id: "CVE-2026-99998", _fetchFailed: true };

setAdvisories([cvePatch("CVE-2026-1", "nginx", "1.31.9"), cvePatch("CVE-2026-2", "OpenSSL", "3.2.1"), gefaald]);
const md1 = buildMarkdown();
check("titel noemt álle producten (nginx en OpenSSL)",
  md1.includes("# Kritieke kwetsbaarheden in nginx en OpenSSL"), true);
check("patchregels per eigen product", [md1.includes("CVE-2026-1: patch beschikbaar (nginx 1.31.9)"), md1.includes("CVE-2026-2: patch beschikbaar (OpenSSL 3.2.1)")], [true, true]);
check("mislukte CVE: eigen 'gegevens niet opgehaald'-adviesregel",
  md1.includes("CVE-2026-99998: gegevens konden niet worden opgehaald"), true);
check("mislukte CVE: eigen tekst in Technische Details",
  md1.includes("**CVE-2026-99998:** de gegevens konden niet worden opgehaald"), true);
check("mislukte CVE: 'geen gegevens' in de CVSS-tabel",
  md1.includes("| CVE-2026-99998 | *geen gegevens* | *geen gegevens* |"), true);
check("mislukte CVE valt NIET onder 'controleer bij de leverancier' (geen patch-oordeel)",
  md1.includes("CVE-2026-99998: controleer bij de leverancier"), false);

setAdvisories([cvePatch("CVE-2026-1", "nginx", "1.31.9"), cvePatch("CVE-2026-2", "OpenSSL", "3.2.1"), cvePatch("CVE-2026-3", "Tomcat", null)]);
const md2 = buildMarkdown();
check("drie producten: 'a, b en c' in de titel",
  md2.includes("# Kritieke kwetsbaarheden in nginx, OpenSSL en Tomcat"), true);
check("wél opgehaalde CVE zonder patchversie: wél 'controleer bij de leverancier'",
  md2.includes("CVE-2026-3: controleer bij de leverancier/distributeur"), true);
check("referenties gegroepeerd per CVE bij meerdere CVE's (elke groep met kopje)",
  [md2.includes("**CVE-2026-1:**"), md2.includes("**CVE-2026-2:**"), md2.includes("**CVE-2026-3:**")], [true, true, true]);
// enkele CVE: platte lijst zonder kopje
setAdvisories([cvePatch("CVE-2026-1", "nginx", "1.31.9")]);
const mdSingle = buildMarkdown();
// De technischedetailsregel bevat óók "**CVE-2026-1:**", dus includes is
// hier geen geldige test op "geen referentiekopje": er wordt geteld. Bij
// één CVE mag de notatie maar één keer voorkomen (de technischedetailsregel,
// de referentielijst is plat zonder kopje); bij meerdere CVE's twee keer.
check("referenties plat (geen CVE-kopje) bij één enkele CVE",
  [mdSingle.includes("- https://example.com/CVE-2026-1"),
   (mdSingle.match(/\*\*CVE-2026-1:\*\*/g) || []).length], [true, 1]);
setAdvisories([]); // weer schone lei voor de overige tests

// ---------- 7. mislukt ophalen is geen 'geen patch' ----------
check("kevStatusText: CVE zonder opgehaalde gegevens -> geen misbruikregel",
  kevStatusText({ id: "CVE-2026-99998", _fetchFailed: true }), null);
check("kevStatusText: mislukt gaat vóór zelfs aanwezige KEV-velden (geen schijnzekerheid)",
  kevStatusText({ id: "CVE-X", _fetchFailed: true, cisaExploitAdd: "2026-01-01" }), null);
check("buildMarkdown: mislukte CVE krijgt eigen 'gegevens niet opgehaald'-melding",
  /gegevens konden niet worden opgehaald/.test(src), true);
check("buildMarkdown: 'mislukt'-patchlijn alleen voor wél opgehaalde CVE's",
  /advisories\.filter\(\(c\) => !c\._fetchFailed && !fixedVersion\(c\)\)/.test(src), true);
check("generate: mislukte CVE blijft als stub in de advisory",
  /_fetchFailed: true/.test(src), true);

// ---------- 8. CVE-verwerkingsstatus ----------
check("cveStatus: rejected -> Afgewezen", cveStatus({ vulnStatus: "Rejected" }).label, "Afgewezen");
check("cveStatus: received -> Nog niet geanalyseerd", cveStatus({ _state: "RECEIVED" }).label, "Nog niet geanalyseerd");
check("cveStatus: analyzed -> null", cveStatus({ vulnStatus: "Analyzed" }), null);

// ---------- 9. CVE-invoervalidatie ----------
// NB: een CVE-serienummer is volgens de CVE-specificatie minimaal vier
// cijfers, en parseCveList aanvaardt "CVE-2026-1" (één cijfer) daarom niet.
// De fixtures hieronder gebruiken realistische viercijferige serienummers;
// echte typos zoals "2026-1" blijven juist wél als ongeldig gerapporteerd.
check("discardedCveTokens: typos komen terug, geldige niet",
  discardedCveTokens("CVE-2026-123158\n2026-99999\nCVE2026-1\n"),
  ["2026-99999", "CVE2026-1"]);
check("discardedCveTokens: alles geldig -> leeg", discardedCveTokens("CVE-2026-1001, CVE-2026-1002"), []);

// 9. Geen ruis van niet-CVE-woorden, wel geplakte leestekens
// accepteren en duplicaten samenvoegen.
check("cleanCveToken: leestekens aan de rand gaan eraf, hoofdletters erop",
  cleanCveToken("  -CVE-2026-123158.  "), "CVE-2026-123158");
check("parseCveList: geplakt 'CVE-2026-1001.' en lijststreepje '- CVE-2026-1002' worden herkend",
  parseCveList("CVE-2026-1001.\n- CVE-2026-1002"), ["CVE-2026-1001", "CVE-2026-1002"]);
check("parseCveList: duplicaten (ook in andere kas) worden samengevoegd",
  parseCveList("CVE-2026-1001, cve-2026-1001, CVE-2026-1002"), ["CVE-2026-1001", "CVE-2026-1002"]);
check("discardedCveTokens: los woord zonder cijfers ('en') is geen ruis",
  discardedCveTokens("CVE-2026-1001 en CVE-2026-1002"), []);
check("discardedCveTokens: '(OpenSSH)' wordt niet gemeld, '2026-9' wel",
  discardedCveTokens("CVE-2026-1001 (OpenSSH) 2026-9"), ["2026-9"]);
check("discardedCveTokens: 'CVE-2026-1001.' is na opschonen geldig -> geen melding",
  discardedCveTokens("CVE-2026-1001."), []);
check("discardedCveTokens: dubbele typo's worden één keer gemeld",
  discardedCveTokens("2026-1 2026-1"), ["2026-1"]);

// ---------- 9b. referenties: groeperen, plafond en dedupe ----------
const refCve = (id, n) => ({
  id, references: Array.from({ length: n }, (_, i) => ({ url: `https://ref/${id}/${i}` })),
});
check("groepeerReferenties: max 4 per CVE",
  groepeerReferenties([refCve("CVE-A", 6)]).map((g) => g.refs.length), [4]);
check("groepeerReferenties: totaalplafond 10 over meerdere CVE's",
  groepeerReferenties([refCve("CVE-A", 5), refCve("CVE-B", 5), refCve("CVE-C", 5)])
    .reduce((n, g) => n + g.refs.length, 0), 10);
check("groepeerReferenties: dubbele URL's over CVE's blijven één keer over",
  groepeerReferenties([
    { id: "CVE-A", references: [{ url: "https://x/1" }, { url: "https://x/2" }] },
    { id: "CVE-B", references: [{ url: "https://x/2" }, { url: "https://x/3" }] },
  ]).flatMap((g) => g.refs.map((r) => r.url)),
  ["https://x/1", "https://x/2", "https://x/3"]);
check("groepeerReferenties: mislukte CVE overgeslagen",
  groepeerReferenties([refCve("CVE-A", 2), { id: "CVE-B", _fetchFailed: true }]).map((g) => g.id), ["CVE-A"]);

// ---------- 10. NVD-rate-limit ----------
check("nvdStapMs: 3 CVE's zonder sleutel -> 1200", nvdStapMs(3, false), 1200);
check("nvdStapMs: 8 CVE's zonder sleutel -> 6500", nvdStapMs(8, false), 6500);
check("nvdStapMs: met API-sleutel altijd 1200", nvdStapMs(8, true), 1200);

const kantEnKlaar = (async () => {

  // ---------- 11. fetchJson en de volledige fallback-route ----------
  const origFetch = sandbox.fetch;

  // 429: één poging, geen zinloze retry binnen hetzelfde 30s-venster
  let attempts = 0;
  // URL-filter: alleen de eigen https://x-verzoeken tellen. Een eventueel
  // nog nazwevend achtergrondverzoek (andere URL) mag de teller niet
  // verhogen van de ene poging die deze check afdwingt naar de twee.
  sandbox.fetch = async (u) => { if (String(u) === "https://x") attempts++; return { ok: false, status: 429 }; };
  const r429 = await fetchJson("https://x", { tries: 3, baseDelay: 5 }).then(
    () => ["geen fout", attempts], (e) => [e.message, attempts]
  );
  check("fetchJson 429: één poging + API-sleutelmelding",
    [r429[1], /API-sleutel/.test(r429[0])], [1, true]);

  // 503: retry/backoff blijft intact
  attempts = 0;
  sandbox.fetch = async (u) => { if (String(u) === "https://x") attempts++; return { ok: false, status: 503 }; };
  await fetchJson("https://x", { tries: 3, baseDelay: 5 }).catch(() => {});
  check("fetchJson 503: drie pogingen (retry/backoff intact)", attempts, 3);

  // Nagemaakte CVE JSON 5.x-respons door de volledige fallback-route:
  // publicatiedatum, CWE en product moeten er alle drie uit komen.
  sandbox.fetch = async () => ({
    ok: true,
    json: async () => ({
      dataType: "CVE_RECORD", dataVersion: "5.1",
      cveMetadata: { state: "PUBLISHED", datePublished: "2026-11-05T15:46:26.488Z" },
      containers: {
        cna: {
          descriptions: [{ lang: "en", value: "sshd password bypass" }],
          problemTypes: [{ descriptions: [{ cweId: "CWE-394", description: "CWE-394 Unexpected Status Code or Return Value" }] }],
          affected: [{ vendor: "OpenBSD", product: "OpenSSH", versions: [{ status: "affected", lessThan: "10.6p2", version: "0" }] }],
          metrics: [{ cvssV3_1: { baseScore: 9.3, baseSeverity: "CRITICAL", vectorString: "CVSS:3.1/AV:L/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H" } }],
          references: [{ url: "https://sshhole.com" }],
        },
      },
    }),
  });
  const cna = await fetchCveProgram("CVE-2026-123158");
  check("fallback: publicatiedatum uit cveMetadata.datePublished",
    cna.published, "2026-11-05T15:46:26.488Z");
  check("fallback: CWE uit problemTypes.cweId", extractCwes(cna), ["CWE-394"]);
  check("fallback: product en patchversie uit affected",
    [extractProducts(cna), patchLine(cna, null)],
    [["OpenBSD OpenSSH < 10.6p2"], "CVE-2026-123158: patch beschikbaar (OpenSSH 10.6p2) \u2014 zie referenties."]);

  // ---------- 12. CVE-fetchcache (sessionStorage) ----------
  clearCveCache();
  let nFetch = 0;
  sandbox.fetch = async () => {
    nFetch++;
    return { ok: true, json: async () => ({ vulnerabilities: [{ cve: { id: "CVE-2026-77", descriptions: [{ lang: "en", value: "cached" }] } }] }) };
  };
  await fetchCve("CVE-2026-77");
  const hit = await fetchCve("CVE-2026-77");
  check("cache: tweede keer geen netwerkgebruik, wél _cached-vlag",
    [nFetch, hit._cached, hit.descriptions[0].value], [1, true, "cached"]);
  // vink "Vers ophalen" -> cache overgeslagen, resultaat wél opnieuw gecachet
  cachedStub("#no-cache").checked = true;
  await fetchCve("CVE-2026-77");
  check("cache: 'Vers ophalen' slaat de cache over", nFetch, 2);
  cachedStub("#no-cache").checked = false;
  const hit2 = await fetchCve("CVE-2026-77");
  check("cache: na 'Vers ophalen' weer een hit (geen extra netwerkgebruik)", [nFetch, hit2._cached], [2, true]);

  sandbox.fetch = origFetch;

  // ---------- 12b. alleen netwerkcalls worden vertraagd ---------------------
  // CVE-2026-77 staat in de cache (sectie 12); de vijf andere niet.
  const zes = ["CVE-2026-77", "CVE-2026-81", "CVE-2026-82", "CVE-2026-83", "CVE-2026-84", "CVE-2026-85"];
  const metCache = netIndexen(zes, true);
  check("cache: cachede CVE valt buiten de netwerkset",
    [metCache.net.has("CVE-2026-77"), metCache.count], [false, 5]);
  // Sinds de bundeling is netIndexen een Set (volgorde van eerste verschijning,
  // geen indexwaarden meer); de netwerkcalls blijven wel in volgorde en de
  // cachede hit ontbreekt.
  check("cache: alleen netwerk-CVE's, in volgorde van eerste verschijning",
    [...metCache.net], ["CVE-2026-81", "CVE-2026-82", "CVE-2026-83", "CVE-2026-84", "CVE-2026-85"]);
  // De stapgrootte schaalt mee met het aantal NETWERKophaalacties: één van
  // de zes is cached, dus nog vijf netwerkcalls en géén opschaling naar 6,5 s
  // (oud gedrag: zes CVE's in totaal zou wél opschalen).
  check("stapgrootte op netwerkcalls: 5 van 6 netwerk blijft 1,2 s",
    nvdStapMs(metCache.count, false), 1200);
  const zonderCache = netIndexen(zes, false); // vink "Vers ophalen"
  check("'Vers ophalen': alles telt mee, wél opschaling",
    [zonderCache.count, nvdStapMs(zonderCache.count, false)], [6, 6500]);
  // De NVD-limiet geldt per verzoek, niet per nummer: de app deelt de
  // netwerkset daarom eerst in chunks en geeft dat aantal aan nvdStapMs.
  check("stapgrootte: de app geeft het aantal chunks door, niet het aantal nummers",
    /nvdStapMs\(chunks\.length/.test(src), true);

  // ---------- 13. geschiedenis van advisory's ----------
  setAdvisories([cvePatch("CVE-2026-1", "nginx", "1.31.9")]);
  setLastMarkdown("tekst-1");
  historyPush();
  historyPush(); // zelfde markdown -> geen dubbele regel
  check("geschiedenis: dubbele regels voorkomen",
    [historyRead().length, historyRead()[0].markdown], [1, "tekst-1"]);
  setLastMarkdown("tekst-2");
  historyPush();
  check("geschiedenis: nieuwste regel bovenaan", [historyRead().length, historyRead()[0].markdown], [2, "tekst-2"]);
  // Dedup over de HELE lijst: een ouder item herstellen en opnieuw opslaan
  // verplaatst het naar boven in plaats van er een duplicaat van te maken.
  const oudKey = historyRead()[1].key;
  historyRestore(oudKey);
  historyPush();
  check("geschiedenis: een hersteld ouder item wordt verplaatst, niet gedupliceerd",
    [historyRead().length, historyRead()[0].markdown,
     historyRead().filter((e) => e.markdown === "tekst-1").length],
    [2, "tekst-1", 1]);
  for (let i = 3; i <= 12; i++) { setLastMarkdown(`tekst-${i}`); historyPush(); }
  check("geschiedenis: plafond van 8 regels", historyRead().length, 8);
  const histKey = historyRead()[0].key;
  setAdvisories([]);
  historyRestore(histKey);
  check("geschiedenis: herstel zet advisory-gegevens terug", getAdvisories().map((c) => c.id), ["CVE-2026-1"]);

  // ---------- 13b. geschiedenis: veldsnapshots en wissen --------------------
  // Veldwaarden vastleggen bij het pushen: de briefvelden van dat moment,
  // zonder browservoorkeuren (API-sleutel) en zonder het CVE-veld.
  cachedStub("#advisory-title").value = "Testtitel";
  cachedStub("#advisory-ref").value = "ADV-2026-001";
  cachedStub("#nvd-apikey").value = "geheim";
  cachedStub("#cve-input").value = "CVE-2026-1";
  setAdvisories([cvePatch("CVE-2026-1", "nginx", "1.31.9")]);
  setLastMarkdown("tekst-velden");
  historyPush();
  const velden = historyRead()[0].fields;
  check("geschiedenis: veldsnapshot bevat de briefvelden van dat moment",
    [velden["advisory-title"], velden["advisory-ref"], velden["prioriteit-select"]],
    ["Testtitel", "ADV-2026-001", "auto"]);
  check("geschiedenis: API-sleutel en CVE-veld zitten níet in het snapshot",
    ["nvd-apikey" in velden, "cve-input" in velden], [false, false]);
  // Herstellen zet ook de velden terug (en schrijft ze naar het veldgeheugen)
  cachedStub("#advisory-title").value = "Wijziging erna";
  cachedStub("#advisory-ref").value = "ADV-9";
  historyRestore(historyRead()[0].key);
  check("geschiedenis: herstel zet de briefvelden terug",
    [cachedStub("#advisory-title").value, cachedStub("#advisory-ref").value],
    ["Testtitel", "ADV-2026-001"]);
  check("geschiedenis: herstel schrijft veldwaarden ook naar het veldgeheugen",
    JSON.parse(sandbox.localStorage.getItem("advisory-writer:velden-v1"))["advisory-title"], "Testtitel");
  // Oud item zonder veldsnapshot: alleen de tekst herstellen, geen crash
  const lijst = historyRead();
  lijst.unshift({ key: "oud-item", label: "01-01", cves: ["CVE-2026-1"], markdown: "m", advisories: [cvePatch("CVE-2026-1", "nginx", "1.31.9")] });
  sandbox.localStorage.setItem("advisory-writer:history-v1", JSON.stringify(lijst));
  cachedStub("#advisory-title").value = "Nog nieuw";
  historyRestore("oud-item");
  check("geschiedenis: oud item zonder snapshot crasht niet en laat velden intact",
    [cachedStub("#advisory-title").value, getAdvisories().map((c) => c.id)], ["Nog nieuw", ["CVE-2026-1"]]);
  // Eén item wissen en de hele lijst legen
  const voorWissen = historyRead().length;
  historyDelete("oud-item");
  check("geschiedenis: Wis item verwijdert alleen het gekozen item",
    [historyRead().length, historyRead().some((e) => e.key === "oud-item")], [voorWissen - 1, false]);
  historyClearAll();
  check("geschiedenis: Wis alles legt de lijst leeg", historyRead().length, 0);
  // Gemaakte dropdownkeuze blijft staan als er intussen een nieuw item bij komt
  setLastMarkdown("tekst-a");
  historyPush();
  const keyA = historyRead()[0].key;
  cachedStub("#history-select").value = keyA;
  setLastMarkdown("tekst-b");
  historyPush(); // nieuwe regel -> dropdown wordt herbouwd
  check("geschiedenis: gemaakte keuze blijft staan na een nieuwe push",
    cachedStub("#history-select").value, keyA);
  setAdvisories([]);

  // ---------- 14. voortgangsmelding en herkenningshint ---------------------
  // De statusWrites-lijst komt na de splitsing uit de harness (gedeeld met
  // de secties 23, 25, 31, 34, 37 en 38 in de andere bestanden).

  // Fix 4: bij een volledig ongeldige lijst toont de vroege return meteen
  // wát er niet werd herkend, in plaats van alleen de standaardtekst.
  cachedStub("#cve-input").value = "2026-99999";
  await generate();
  const hintMsg = statusWrites[statusWrites.length - 1];
  check("hint: alles ongeldig -> standaardtekst èn herkenningsinfo",
    [hintMsg.includes("Voer minstens één geldig CVE-nummer in"), hintMsg.includes("Niet als CVE herkend: 2026-99999")],
    [true, true]);

  // Fix 3: echte voortgang. Twee CVE's, trage NVD-respons: er moet één
  // startmelding zijn plus één update per VOLTOOIDE ophaalactie (oud gedrag:
  // alle meldingen draaiden synchroon op t=0, alleen het laatste nummer was
  // zichtbaar). Stap van 1,2 s maakt deze test merkbaar maar niet traag.
  let nvdCalls = 0;
  // Begrijpt beide NVD-vormen: het gebundelde cveIds=-verzoek van de
  // bundelroute en het individuele cveId=-verzoek van de terugval per nummer.
  sandbox.fetch = async (url) => {
    if (url.includes("services.nvd")) {
      nvdCalls++;
      const lijst = decodeURIComponent(
        url.includes("cveIds=") ? url.split("cveIds=")[1] : url.split("cveId=")[1]
      ).split(",");
      return { ok: true, json: async () => ({ vulnerabilities: lijst.map((id) => ({ cve: { id, descriptions: [{ lang: "en", value: "d" }] } })) }) };
    }
    return { ok: true, text: async () => "", json: async () => ({}) };
  };
  clearCveCache();
  statusWrites.length = 0;
  // Let op: viercijferige serienummers — de valideer-regel CVE-\d{4}-\d{4,}
  // wijst driedigits-IDs af, en generate() keert dan vroeg terug vóórdat er
  // ook maar één voortgangsmelding is geschreven.
  cachedStub("#cve-input").value = "CVE-2026-2001, CVE-2026-2002";
  await generate();
  // Let op: loadDisclaimer() schrijft ook een statusmelding vóór de startmelding,
  // dus zoeken in plaats van index 0.
  check("voortgang: startmelding met aantal op te halen",
    statusWrites.find((w) => w.startsWith("Ophalen van")), "Ophalen van 2 CVE's (2 op te halen)...");
  check("voortgang: één update per voltooide CVE",
    statusWrites.filter((w) => /voltooid/.test(w)).map((w) => w.match(/(\d)\/2 voltooid/)[1]), ["1", "2"]);
  check("voortgang: eindmelding 'Klaar' sluit af",
    statusWrites[statusWrites.length - 1].startsWith("Klaar. 2 CVE(s) verwerkt"), true);

  // Tweede run: alles staat in de cache — de startmelding zegt dat expliciet
  // en er gaan geen NVD-calls meer weg (cache-bewuste melding).
  statusWrites.length = 0;
  const nvdCallsVooraf = nvdCalls;
  await generate();
  check("voortgang: volledig cachede run meldt de cache-verdeling",
    statusWrites.find((w) => w.startsWith("Ophalen van")), "Ophalen van 2 CVE's (0 op te halen, 2 uit cache)...");
  check("voortgang: cachede run doet géén nieuwe NVD-calls",
    nvdCalls, nvdCallsVooraf);

  // try/finally rond de ophaal- en renderfase. Een
  // onverwachte fout (hier afgedwongen via een gooiende createElement in
  // renderCveCards) mocht de genereerknop niet eeuwig op disabled laten
  // staan, en de statusbalk moest van "Ophalen..." naar een foutmelding.
  {
    const origCreate = sandbox.document.createElement;
    sandbox.document.createElement = () => { throw new Error("renderfout"); };
    // Het afgedwongen foutpad logt zichzelf in de app via console.error; die
    // run-ruis is bewezen gedrag en geen foutval, dus de vm-console gaat
    // tijdelijk op stil (de tests zelf loggen via de buitenste console).
    const origConsole14 = sandbox.console;
    sandbox.console = { log: noop, warn: noop, error: noop };
    cachedStub("#cve-input").value = "CVE-2026-3001"; // vier cijfers, idem
    let gegooid = false;
    try { await generate(); } catch { gegooid = true; } // mag niet meer doorlekken
    sandbox.console = origConsole14;
    // Fix 2: niet alleen de genereerknop, maar alle vijf de knoppen die
    // generate() uitschakelt moeten na élke uitkomst weer aan zijn. De
    // andere vier stonden daarvoor alleen in de geslaagde afloop van
    // generateUitvoeren en bleven na deze fout op slot staan.
    check("try/finally: onverwachte fout herstelt genereerknop en meldt netjes",
      [gegooid, cachedStub("#fetch-btn").disabled,
       statusWrites[statusWrites.length - 1].includes("onverwachte fout")],
      [false, false, true]);
    check("try/finally: ook kopiëren, downloaden en beide PDF-knoppen zijn hersteld",
      [cachedStub("#copy-btn").disabled, cachedStub("#download-btn").disabled,
       cachedStub("#pdf-btn").disabled, cachedStub("#pdf-opmaak").disabled],
      [false, false, false, false]);
    sandbox.document.createElement = origCreate;
  }

  // ---------- 14b. volledige ophaalmislukking: ook dan alle knoppen vrij ----------
  // Fix 2, tweede tak: als élk CVE ophalen mislukt, keert generateUitvoeren
  // vroeg terug op de plek waar de knopafloop ontbreekt — vóór de render-
  // en KEV/EPSS-fase. De finally van generate() moet ook díe weg afdekken.
  {
    const origFetch14b = sandbox.fetch;
    const origCreate14b = sandbox.document.createElement;
    // Alle NVD- en CVE Program-verzoeken geven 503: fetchCve put beide
    // routes en gooit, zodat elk nummer als mislukt-stub eindigt.
    sandbox.fetch = async () => ({ ok: false, status: 503 });
    // 503 op élke URL: de bundelcall faalt (na de normale retries), de
    // terugval per nummer faalt op beide routes, dus het enige nummer
    // eindigt als mislukt-stub en de vroegtijdige return wordt afgedwongen.
    clearCveCache();
    cachedStub("#cve-input").value = "CVE-2026-4001";
    cachedStub("#copy-btn").disabled = false;
    cachedStub("#download-btn").disabled = false;
    cachedStub("#pdf-btn").disabled = false;
    cachedStub("#pdf-opmaak").disabled = false;
    statusWrites.length = 0;
    // Verwachte console-waarschuwing van de mislukte bundelcall:
    // vm-console tijdelijk afzetten, zoals bij de andere afgedwongen foutpaden.
    const origConsole14b = sandbox.console;
    sandbox.console = { log: noop, warn: noop, error: noop };
    await generate();
    sandbox.console = origConsole14b;
    check("volledige mislukking: melding 'Ophalen mislukt voor'",
      statusWrites[statusWrites.length - 1].startsWith("Ophalen mislukt voor: CVE-2026-4001"), true);
    check("volledige mislukking: alle vijf de knoppen zijn weer bedienbaar",
      [cachedStub("#fetch-btn").disabled, cachedStub("#copy-btn").disabled,
       cachedStub("#download-btn").disabled, cachedStub("#pdf-btn").disabled,
       cachedStub("#pdf-opmaak").disabled],
      [false, false, false, false, false]);
    sandbox.fetch = origFetch14b;
    sandbox.document.createElement = origCreate14b;
  }

  // --- 15. A11y en API-sleutelveld (fixen 6 en 7) -------------------------
  // Statische checks: de vaste aria-attributen in index.html en app.js.
  // (htmlSrc en cssSrc komen na de splitsing uit de harness.)
  check("a11y: statusbalk is aria-live-region",
    /<p id="status"[^>]+aria-live="polite"/.test(htmlSrc), true);
  check("a11y: tabs starten met aria-pressed",
    /id="tab-preview"[^>]+aria-pressed="true"/.test(htmlSrc) &&
    /id="tab-raw"[^>]+aria-pressed="false"/.test(htmlSrc), true);
  check("a11y: raw-textarea heeft eigen aria-label",
    /id="advisory-raw"[^>]+aria-label=/.test(htmlSrc), true);
  check("a11y: API-sleutelveld is wachtwoordveld",
    /type="password" id="nvd-apikey" autocomplete="off"/.test(htmlSrc), true);
  // Regressie van die fix: het wachtwoordveld moet meedraaien in dezelfde
  // veldselectoren als de andere inputs, anders verliest het zijn donkere
  // thema-stijl en rendert het als wit browser-standaardveld.
  check("stijl: wachtwoordveld valt onder de gewone veldstijl",
    /input\[type="text"\],\s*input\[type="password"\],\s*textarea,\s*select\s*\{/.test(cssSrc), true);
  check("a11y: beschrijving-veld op de kaart heeft aria-label",
    /textarea class="desc-edit"[^>]+aria-label=/.test(src), true);

  // Gedrag: een tabklik moet aria-pressed meebewegen (niet alleen de class).
  cachedStub("#tab-raw").listeners.click.forEach((f) => f());
  check("a11y: klik Markdown-tab zet aria-pressed om",
    [cachedStub("#tab-raw").attrs["aria-pressed"], cachedStub("#tab-preview").attrs["aria-pressed"]], ["true", "false"]);
  cachedStub("#tab-preview").listeners.click.forEach((f) => f());
  check("a11y: klik Rendered-tab herstelt aria-pressed",
    [cachedStub("#tab-raw").attrs["aria-pressed"], cachedStub("#tab-preview").attrs["aria-pressed"]], ["false", "true"]);

  // --- 16. mdToHtml: de mini-renderer (was het enige ongeteste onderdeel) --
  check("mdToHtml: kopniveaus h1 t/m h4",
    [mdToHtml("# A").includes("<h1>A</h1>"), mdToHtml("## B").includes("<h2>B</h2>"),
     mdToHtml("#### D").includes("<h4>D</h4>")], [true, true, true]);
  check("mdToHtml: ongenummerde lijst",
    mdToHtml("- a\n- b"), "<ul>\n<li>a</li>\n<li>b</li>\n</ul>");
  check("mdToHtml: tabel met kopregel, separatorrij overgeslagen",
    mdToHtml("| A | B |\n| --- | --- |\n| 1 | 2 |\n\nx")
      .includes("<table>\n<tr><th>A</th><th>B</th></tr>\n<tr><td>1</td><td>2</td></tr>\n</table>"), true);
  check("mdToHtml: inline-opmaak vet, schuin, code en koppeling",
    mdToHtml("**vet** *schuin* `code` [klik](https://x.nl/a)"),
    "<p><strong>vet</strong> <em>schuin</em> <code>code</code> <a href=\"https://x.nl/a\" target=\"_blank\" rel=\"noopener noreferrer\">klik</a></p>");
  // Koppelingen met een uitvoerbaar schema worden kale tekst in plaats van
  // een href: de advisorytekst bevat gebruikersinvoer (bewerkbare
  // beschrijvingen) en de preview zet die als HTML neer.
  check("mdToHtml: javascript:, data: en vbscript: worden geen koppeling",
    [mdToHtml("[klik](javascript:alert)"), mdToHtml("[klik](data:text/html,x)"),
     mdToHtml("[klik](vbscript:x)")],
    ["<p>klik</p>", "<p>klik</p>", "<p>klik</p>"]);
  check("mdToHtml: http(s), mailto, relatief en anker blijven koppelingen",
    [mdToHtml("[a](https://x.nl)").includes("<a href=\"https://x.nl\""),
     mdToHtml("[a](mailto:c@x.nl)").includes("<a href=\"mailto:c@x.nl\""),
     mdToHtml("[a](/pad)").includes("<a href=\"/pad\""),
     mdToHtml("[a](#kop)").includes("<a href=\"#kop\"")],
    [true, true, true, true]);
  check("mdToHtml: kale URL wordt klikbaar (autolink)",
    mdToHtml("Zie https://example.com/a voor meer").includes('href="https://example.com/a"'), true);
  // Autolink mocht de afsluitende punt (of het sluitende haakje) van de zin
  // niet meer in de href slepen: de punctuatie valt buiten de ankertag.
  check("mdToHtml: afsluitende punt blijft buiten de link (autolink)",
    mdToHtml("Zie https://example.com/a.").includes(">https://example.com/a</a>."), true);
  check("mdToHtml: sluitende haak na de URL blijft buiten de link",
    mdToHtml("(bron: https://example.com/a)").includes(">https://example.com/a</a>)"), true);
  check("mdToHtml: <br> in celtekst blijft een echte regelbreking (CVSS-tabel)",
    mdToHtml("| A |\n| --- |\n| **9.8 (Kritiek)** <br>Vector: `V` |").includes("<br>Vector: <code>V</code>"), true);
  check("mdToHtml: HTML in brontekst wordt escaped (geen ruwe tags, XSS-veilig)",
    [mdToHtml("<script>alert(1)</script>").includes("&lt;script&gt;"),
     mdToHtml("<b>x</b>").includes("<b>")], [true, false]);
  check("mdToHtml: codeblok met triple backticks",
    [mdToHtml("```\nvector\n```").includes("<pre><code>"),
     mdToHtml("```\nvector\n```").includes("</code></pre>")], [true, true]);
  check("mdToHtml: blockquote, horizontale lijn en alinea-samenvoeging",
    [mdToHtml("> citaat").includes("<blockquote>citaat</blockquote>"),
     mdToHtml("---").includes("<hr>"),
     mdToHtml("regel een\nregel twee").includes("<p>regel een regel twee</p>")], [true, true, true]);
  // Opeenvolgende citaatregels horen in één blockquote: elke regel kreeg
  // eerder een eigen blok met eigen marge en rand, wat een citaat van drie
  // regels tot drie losse blokken maakte.
  check("mdToHtml: opeenvolgende citaatregels vormen één blockquote",
    mdToHtml("> een\n> twee\n\nlos"),
    "<blockquote>een<br>twee</blockquote>\n<p>los</p>");
  check("mdToHtml: een lege regel sluit het citaat af",
    mdToHtml("> een\n\n> twee").match(/<blockquote>/g).length, 2);

  // --- 17. print-PDF: paginanummers, lopende kop en favicon --------------
  check("pdf: paginanummers via @page-margebox (counter(page) / counter(pages))",
    /@bottom-center\s*\{[^}]*counter\(page\)[^}]*counter\(pages\)/.test(src), true);
  check("pdf: lopende kop op elke pagina met advisorynummer/titel",
    /@top-center \{ content: "\$\{koptekst\}"/.test(src), true);
  // De kopstriping en -afkapping leven in één gedeelde helper (pdfKoptekst),
  // zodat de PDF-routes nooit uit elkaar kunnen lopen. De teller is drie: de
  // helper wordt in jsPDF-tekstexport, printdialoog én html2canvas-raster
  // aangeroepen (de raster-route kwam later bij deze check; de oude eis van
  // twee liet die route buiten beschouwing).
  check("pdf: koptekst-striping via de gedeelde pdfKoptekst-helper (alle drie de routes)",
    /\["'\\\\<>\\n\\r\]\/g/.test(src) && /function pdfKoptekst\(\)/.test(src) &&
    (src.match(/const koptekst = pdfKoptekst\(\);/g) || []).length === 3, true);
  // Opruimen van het print-iframe luistert naar afterprint in plaats van een
  // vaste timeout: print() is in Firefox/Safari niet blokkerend, dus bij een
  // vaste 1 s kon het iframe tijdens de open dialoog verdwijnen.
  check("pdf: iframe-opruiming via afterprint-event (geen vaste 1 s meer)",
    /addEventListener\("afterprint", cleanup\)/.test(src) && !/setTimeout\(\(\) => iframe\.remove\(\), 1000\)/.test(src), true);
  check("pdf: opruimen is dubbelingsbestendig en heeft een vangnet-timeout",
    [/if \(verwijderd\) return;/.test(src), /setTimeout\(cleanup, 120000\)/.test(src)], [true, true]);
  check("favicon: inline SVG-favicon in index.html (geen extra verzoek)",
    /rel="icon"[^>]*data:image\/svg\+xml/.test(htmlSrc), true);

  // --- 18. cosmetica (drie kleine afwerkingen) ----------------------------
  // Een geschiedenisitem zónder CVE-gegevens moest de kaarten van
  // de vorige advisory van het scherm halen (oud gedrag: ze bleven staan).
  const lijstLeeg = historyRead();
  lijstLeeg.unshift({ key: "leeg-item", label: "02-02", cves: [], markdown: "m-leeg", fields: {}, advisories: [] });
  sandbox.localStorage.setItem("advisory-writer:history-v1", JSON.stringify(lijstLeeg));
  cachedStub("#cve-cards").innerHTML = "oude kaarten";
  cachedStub("#data-panel").classLog.length = 0;
  historyRestore("leeg-item");
  check("geschiedenis: herstel zonder CVE-gegevens wist oude kaarten en verbergt het paneel",
    [cachedStub("#cve-cards").innerHTML,
     cachedStub("#data-panel").classLog.some(([op, c]) => op === "add" && c === "hidden")],
    ["", true]);
  // De _cached-vlag zegt buiten de genereerbeurt niets en hoeft niet
  // mee in de opslag; _descEdit (handmatige beschrijving) wél.
  setAdvisories([{ id: "CVE-2026-1", _descEdit: "handmatige tekst", _cached: true }]);
  setLastMarkdown("opslag-check");
  historyPush();
  const opgeslagen = historyRead()[0].advisories[0];
  check("opslag: _cached-vlag blijft buiten de opslag-JSON",
    Object.prototype.hasOwnProperty.call(opgeslagen, "_cached"), false);
  check("opslag: _descEdit blijft wél bewaard (handmatige beschrijving)",
    opgeslagen._descEdit, "handmatige tekst");
  // Het cache-toggle-label heeft geen inline style meer in de HTML,
  // de halfvette tekst komt nu uit een CSS-klasse.
  check("cache-toggle: inline style uit HTML, halfvet nu via .cache-toggle .hint in CSS",
    [!htmlSrc.includes("style=\"font-weight:600\""), /\.cache-toggle \.hint\s*\{[^}]*font-weight:\s*600/.test(cssSrc)],
    [true, true]);

  // --- 19. EPSS: exploitkans van FIRST (uitbreidingsronde) ----------------
  // De live-API (geverifieerd 22-11-2026) levert een array van objecten:
  // data: [{ cve, epss, percentile, date }]. De objectvorm uit sommige
  // documentatie blijft als tweede tak ondersteund.
  check("EPSS: array-respons (live API-vorm) correct omgezet",
    epssUitRespons({ data: [
      { cve: "CVE-2026-1", epss: "0.97", percentile: "0.995", date: "2026-11-21" },
      { cve: "CVE-2026-2", epss: "0.01", date: "2026-11-21" }, // zonder percentiel
    ] }),
    { "CVE-2026-1": { score: 0.97, percentile: 0.995, date: "2026-11-21" },
      "CVE-2026-2": { score: 0.01, percentile: null, date: "2026-11-21" } });
  check("EPSS: object-respons (documentatievorm) werkt ook",
    epssUitRespons({ data: { "CVE-2026-1": "0.97" }, percentile: { "CVE-2026-1": "0.995" } }),
    { "CVE-2026-1": { score: 0.97, percentile: 0.995, date: null } });
  check("EPSS: niet-numerieke score overgeslagen, lege respons netjes leeg",
    [Object.keys(epssUitRespons({ data: [{ cve: "CVE-1", epss: "geen getal" }] })).length,
     Object.keys(epssUitRespons({})).length], [0, 0]);

  // Schone start: cache en een eventuele storestatus uit eerdere secties
  // terugzetten, zodat de teller hier vanaf nul begint.
  clearEpssCache();
  let epssCalls = 0;
  let epssUrl = "";
  const origFetch19 = sandbox.fetch;
  sandbox.fetch = async (url) => {
    if (String(url).includes("api.first.org")) {
      epssCalls++;
      epssUrl = String(url);
      return { ok: true, json: async () => ({ data: [
        { cve: "CVE-2026-1", epss: "0.97", percentile: "0.995", date: "2026-11-21" },
        { cve: "CVE-2026-2", epss: "0.01", date: "2026-11-21" },
        { cve: "CVE-2026-5", epss: "0.5", percentile: "0.9" }, // zonder datum
      ] }) };
    }
    throw new Error("geen netwerk in test");
  };
  await laadEpss(["CVE-2026-1", "CVE-2026-2"]);
  await laadEpss(["CVE-2026-1"]); // beide bekend: geen nieuw verzoek nodig
  check("EPSS: één gebundeld verzoek (comma-gescheiden), daarna uit de 24-u-cache",
    [epssCalls, epssUrl.includes("cve=CVE-2026-1,CVE-2026-2")], [1, true]);
  check("EPSS: cache staat in sessionStorage (overleeft een herladen)",
    JSON.parse(sandbox.sessionStorage.getItem("advisory-writer:epss-v1")).scores["CVE-2026-1"].score, 0.97);
  await laadEpss(["CVE-2026-3"]); // niet in het model: komt als { score: null } in de cache
  await laadEpss(["CVE-2026-3"]); // bekend-onbekend: géén tweede verzoek
  check("EPSS: 'niet in model' wordt onthouden en niet opnieuw opgevraagd", epssCalls, 2);
  check("EPSS: regeltekst met Nederlandse komma en percentiel (en zonder percentiel)",
    [epssRegelTekst({ id: "CVE-2026-1" }).includes("EPSS-inschatting: 0,97 (99,5e percentiel)"),
     epssRegelTekst({ id: "CVE-2026-2" }).includes("EPSS-inschatting: 0,01 \u2014")], [true, true]);
  check("EPSS: onbekend of niet-in-model CVE levert geen regel op",
    [epssRegelTekst({ id: "CVE-2026-3" }), epssRegelTekst({ id: "CVE-2026-4" })], [null, null]);
  // De modeldatum mee tonen: de cache is maximaal 24 uur oud, dus de getoonde
  // run is nagenoeg altijd de meest recente; zonder datum in de respons valt
  // het stukje weg (exacte tekstcheck, dus zonder lokaal-afhankelijke datum).
  await laadEpss(["CVE-2026-5"]);
  check("EPSS: modeldatum uit de respons staat in de regel",
    epssRegelTekst({ id: "CVE-2026-1" }).includes("(FIRST EPSS, model "), true);
  check("EPSS: respons zonder modeldatum levert geen losse modelvermelding",
    epssRegelTekst({ id: "CVE-2026-5" }),
    "EPSS-inschatting: 0,5 (90e percentiel) \u2014 kans op misbruik in de komende 30 dagen (FIRST EPSS).");
  check("EPSS: mislukt CVE doet geen kansclaim",
    epssRegelTekst({ id: "CVE-2026-1", _fetchFailed: true }), null);
  setAdvisories([cvePatch("CVE-2026-1", "nginx", "1.31.9")]);
  check("buildMarkdown: EPSS-regel in Technische Details",
    buildMarkdown().includes("EPSS-inschatting: 0,97 (99,5e percentiel)"), true);
  check("EPSS: badge op de CVE-kaart met drempelkleuren (broncode-check)",
    /class="badge \$\{epss\.score >= 0\.5 \? "high"/.test(src), true);
  check("EPSS: statusmelding bij niet beschikbaar (broncode-check)",
    /EPSS niet beschikbaar \(api\.first\.org\)/.test(src), true);
  clearEpssCache();
  sandbox.fetch = async () => { throw new Error("geen netwerk in test"); };
  await laadEpss(["CVE-2026-1"]); // faalt: epssFailed aan, geen tweede poging meer
  await laadEpss(["CVE-2026-1"]);
  check("EPSS: bij een storing valt de regel weg en wordt niet opnieuw geprobeerd",
    epssInfo({ id: "CVE-2026-1" }), null);
  sandbox.fetch = origFetch19;

  // --- 20. Distributeurtrackers (uitbreidingsronde) ---------------------
  // URL-vormen live geverifieerd 22-11-2026: Debian en Ubuntu houden het
  // CVE-nummer zoals het is, Red Hat gebruikt kleine letters, SUSE vraagt
  // om een afsluitende slash. Een distributeur die een CVE niet volgt, geeft
  // zelf een 404: dat is het antwoord van de tracker, geen kapotte link.
  check("distributeurlinks: zeven controlelinks in de geverifieerde URL-vormen",
    distributeurRegels([{ id: "CVE-2026-123158" }]),
    ["- CVE-2026-123158: Debian https://security-tracker.debian.org/tracker/CVE-2026-123158 \u00b7 Ubuntu https://ubuntu.com/security/CVE-2026-123158 \u00b7 Red Hat https://access.redhat.com/security/cve/cve-2026-123158 \u00b7 SUSE https://www.suse.com/security/cve/CVE-2026-123158/ \u00b7 Fedora https://cve.fedoraproject.org/#/cve/CVE-2026-123158 \u00b7 Amazon Linux https://alas.aws.amazon.com/cve/html/CVE-2026-123158.html · Alpine https://security.alpinelinux.org/vuln/CVE-2026-123158"]);
  // De twee nieuwsten van de uitbreidingsronde apart bewaakt: juist hun
  // vormen wijken het meest af van de vier bestaande (hash-route van de
  // Fedora-CVE-website resp. .html-achtervoegsel bij ALAS). In de grote
  // streng hierboven zou een typefout anders makkelijk meekomen.
  check("distributeurlinks: Fedora-hash-route en Amazon-.html-vorm in elke regel",
    [distributeurRegels([{ id: "CVE-1" }])[0].includes("https://cve.fedoraproject.org/#/cve/CVE-1"),
     distributeurRegels([{ id: "CVE-1" }])[0].includes("https://alas.aws.amazon.com/cve/html/CVE-1.html")],
    [true, true]);
  check("distributeurlinks: mislukte CVE overgeslagen, maximum van drie regels",
    distributeurRegels([{ id: "CVE-1" }, { id: "CVE-F", _fetchFailed: true },
      { id: "CVE-2" }, { id: "CVE-3" }, { id: "CVE-4" }]).map((r) => r.split(":")[0]),
    ["- CVE-1", "- CVE-2", "- CVE-3"]);
  // advisories staat nog op het nginx-CVE uit sectie 19: het blok moet mee.
  check("buildMarkdown: distributeurtrackers-blok na de referenties",
    [buildMarkdown().includes("**Distributeurtrackers (controleer de pakketstatus per distributie):**"),
     buildMarkdown().includes("https://www.suse.com/security/cve/CVE-2026-1/")], [true, true]);
  setAdvisories([{ id: "CVE-9", _fetchFailed: true }]);
  check("distributeurlinks: blok vervalt bij uitsluitend mislukte CVE's",
    buildMarkdown().includes("Distributeurtrackers"), false);
  setAdvisories([]);

})();

// Kern-suite: secties 1-20 (zie de kop van dit bestand). De ondergrens is
// een ruime sanity-borg (verving de oude 322-borg van het ene bestand): een
// kapotte import of een vroegtijdige gooi faalt hier, groeien mag altijd.
registreerSuite("advisory-writer UI-suite (kern)", 100, kantEnKlaar);
