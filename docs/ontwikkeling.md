# Ontwerp, verificatie en open opties

Terug naar de [README](../README.md).

## Preview-renderer (mdToHtml)

De preview en de PDF-export gebruiken een eigen mini-renderer (`mdToHtml`), geen externe markdown-library. Sinds de tests erop draaiden, is een dode codetak gevonden en gefixt: het blockquote-onderdeel testte op `^>`, maar de regels worden vóór de renderloop ge-escaped, dus een citation-teken staat daar als `&gt;` — die test was altijd onwaar. De renderer kent nu: koppen (h1 t/m h4), ongenummerde lijsten, tabellen met kopregel (separatorrij wordt overgeslagen), inline vet/schuin/code, markdown-koppelingen, afbeeldingen (`![alt](url)` → `<img loading="lazy" referrerpolicy="no-referrer">`, vóór de koppelingverwerking; nodig voor het stroomschema — lazy laden kost de printdialoog en html2canvas-pro niets, die laden de plaatjes zelf), autolinks van kale URL's, `<br>`-doorlaat in celtekst (nodig voor de CVSS-tabellen), `pre/code`-blokken, blockquotes, horizontale lijnen en alinea-samenvoeging. Aansluitende `>`-regels worden in één `<blockquote>` verzameld (met `<br>` ertussen); een lege regel sluit het citaat. HTML in de brontekst wordt wegge-escaped via `escHtml` — de enige escape-helper van de app, ook gebruikt door de kaarten (XSS-veilig: de advisorytekst bevat gebruikersinvoer). De autolink laat afsluitende leestekens (`. , ; : ! ? )`) buiten de koppeling: "Zie https://x.nl/a." linkt zonder de punt, het teken staat na de `</a>`.

## Referenties: gegroepeerd en met plafond

Drie CVE's konden samen ~18 links in één platte lijst opleveren. De referenties worden nu **per CVE gegroepeerd** (elke groep onder een kopje `**CVE-...:**`; plat zonder kopje bij één enkele CVE), met een maximum van **4 per CVE** en **10 totaal**; dubbele URL's (vaak dezelfde third-party-advisories bij meerdere CVE's) blijven één keer over. Vendor Advisory en Patch blijven voorgetrokken.

## Meertaligheid (interface, beschrijvingen en brief)

Meertaligheid draait op drie ontkoppelde lagen, elk met eigen keuzeveld naast de prioriteit: **Interfacetaal** voor de bediening, **Beschrijvingstaal** voor de opgehaalde CVE-teksten en **Taal brief** voor de advisory zelf. De drie zijn volledig onafhankelijk: een Engelstalige bediening met een Nederlandse brief met Engelse beschrijvingen kan, en andersom.

**Interfacetaal**: de hele bediening — koppen, labels, hints, placeholders, knoppen, het footer-paragraph, de statusmeldingen, de CVE-kaarten en de geschiedenislijst — volgt het veld met drie keuzen: **Automatisch (browsertaal)** (elke andere taal dan `nl-*` wordt Engels; zonder browsertaal blijft de app Nederlands), **Nederlands** en **English**. De werking: één woordenboek `UI_TEKSTEN` (NL/EN) met `T(sleutel, vervangers)` (met `{placeholder}`-vulling; een ontbrekende sleutel geeft de sleutel zelf terug, nooit leeg), statieveelvertaling via `data-i18n`/`-html`/`-title`/`-ph`/`-aria`-attributen in `index.html` (aangebracht door `vertaalUi()`, dat ook `<html lang>` en de documenttitel zet), en runtime-teksten die allemaal via het woordenboek lopen. Bij een wissel van het veld worden kaarten, geschiedenis en statusregel direct herbouwd; statusmeldingen die via een woordenboeksleutel zijn gezet (`statusT`), worden dan in de nieuwe taal herschreven, en samengestelde meldingen (meerdere stukken in één regel) blijven in de taal waarin ze begonnen. De ernstlabels op de kaarten volgen mee (Low/Medium/High/Critical via `ernstLabel()`), ook in de **kopbadge** van de kaart (die toonde eerst de rauwe NVD-waarde `CRITICAL` naast de vertaalde boxen eronder); de brief gebruikt `briefErnst()`, dat dezelfde tabel in de brieftaal hanteert. De **console** (ontwikkelfouten met het app-prefix) blijft Nederlands. De keuze is een kijkinstelling: onthouden tussen sessies (LocalStorage), maar niet bevroren in geschiedenis en deellink.

**Taal brief**: de advisory is product, niet bediening, en krijgt daarom een eigen, **vaste** keuze met twee opties (Nederlands, English) — bewust zónder auto en zónder browser, want hetzelfde CVE-nummer mag niet ongevraagd in twee talen uit de bus komen. Het veld stuurt de template-woorden van `buildMarkdown` aan via woordenboek `BRIEF_TEKSTEN` (NL/EN) met `B(sleutel, vervangers)`: titel, aankondigingszin (met bijnaamzin), de vier koppen, de drie standaardimpactteksten (uit de CVSS-vector), de patchregels, de drie standaardadviezen, de KEV- en EPSS-regel, de CVSS-tabelkop met -cellen en -toelichting, de referentie- en distributeurkoppen, de afsluiting, de geadresseerdenregel en de **ingebouwde** disclaimer (twee varianten). Ook de datums in de brief volgen mee (`briefDatum`: "5 november 2026" of "5 November 2026"), en de EPSS-decimalen krijgen in het Engels een punt in plaats van een komma. De datumomzetting is één functie (`datumNaarTekst`) met drie ingangen: `nlDate` (statusbalk), `kaartDatum` (de CVE-kaart, volgt de **interfacetaal**) en `briefDatum` (de brief). Twee invoervormen worden met de hand omgezet en zijn daarmee ICU-onafhankelijk: `dd-mm-jjjj ...` uit het publicatieveld en de ISO-datum (`YYYY-MM-DD`) uit NVD en CVE Program; de ISO-tak voorkomt bovendien dat `new Date("2026-11-05")` als UTC-middernacht wordt gelezen en westelijk van UTC de dag ervoor oplevert. De **grenzen** zijn bewust: eigen ingevulde veldteksten (aanhef, opening, eigen impact, eigen handelingsperspectieven, geadresseerden en de aankondiger) worden niet vertaald — dat schrijf je in één keer in de taal van de lezer — en een extern `disclaimer.md` is één bestand in één taal en volgt het bestand zelf, niet de keuze. De standaard staat op Nederlands: bij keuze "nl" is de output byte-voor-byte de brief van vóór deze optie (de bestaande NL-tests uit de secties 6, 20 en 24 bewaken dat). De keuze is géén kijkinstelling maar briefinhoud: hij wordt onthouden (LocalStorage) en reist, anders dan de andere twee talen, wél mee in het geschiednissnapshot — bij herstel komt de brief terug in de taal waarin hij toen stond.

Een CVE-respons bevat per beschrijving een taaltag: naast het Engelse CNA-exemplaar levert de NVD waar beschikbaar een niet-Engelse beschrijving (en de CNA-backstop levert wat de CNA zelf aanlevert). Het keuzeveld **Beschrijvingstaal** bepaalt welk exemplaar op de kaarten en in Technische Details beland:

- **Automatisch (browsertaal)** (standaard): een Nederlandstalige browser (`nl-*`) kiest Nederlands, elke andere kiest Engels — precies het oude gedrag voor wie het veld niet aanraakt.
- **Nederlands (waar beschikbaar)** en **Engels**: vaste voorkeuren. De valroute is vast en kort: eerst een exacte taaltag (`en-US` valt onder `en`), dan dezelfde hoofdtalige (`nl-BE` telt voor `nl`), dan het Engelse exemplaar als wereldwijde standaard, en anders de eerste beschrijving. Een CVE zonder Nederlandse beschrijving ziet er bij voorkeur NL er dus exact zo uit als altijd — er verandert niets aan de tekst, alleen de bronkeuze is er.
- De voorkeur gaat **alleen over de opgehaalde beschrijving**: interface en brief volgen hun eigen keuzes (hierboven).
- Een **handmatig bewerkte beschrijving** op de kaart gaat boven élke taalkeuze; wissel terug en de brontekst volgt weer de voorkeur.
- De voorkeur is een **browservoorkeur**: hij wordt onthouden (LocalStorage) en bij een wissel worden de kaarten en de advisory direct herbouwd (live-herbouw); bij een geschiedenisherstel blijft de huidige voorkeur staan (het veld reist bewust níet mee in het veldsnapshot, net als de API-sleutel en de PDF-vinkjes). Bij compacte opslag overleeft naast het eerste en het Engelse ook het taalkeuze-exemplaar de compactie, zodat een na herstel gebouwde advisory bij voorkeur NL niet alsnog op Engels terugvalt.

## Geverifieerd

API-test (live-respons): `https://services.nvd.nist.gov/rest/json/cves/2.0?cveId=CVE-2026-123158` levert beschrijving, CVSS 3.1 (8.1 HIGH, vector `CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:H/I:H/A:H`, type Secondary), CWE-394, affected (`OpenBSD OpenSSH < 10.6p2, Linux`), 18 referenties, `cisaExploitAdd: 2026-11-09`, `cisaActionDue: 2026-11-12` en SSVC (`exploitation: active`, `automatable: no`, `technicalImpact: total`). De parser verwerkt zowel het `affected`-formaat als het legacy `configurations`/CPE-formaat, en beide API's.

### CVSS-parsing (bugfix)

Eerder werd de CVSS-score/vector niet getoond. Oorzaak: de code las `metric.severity`, maar NVD API 2.0 plaatst de ernst in `metric.cvssData.baseSeverity` — daardoor werd elke metric genegeerd. Verder:

- Bij ontbreken van een NVD-analyse (status *Received*, zoals CVE-2026-99999) is er alleen een **Secondary** (CNA) metric; die wordt nu als fallback gebruikt (9.3 CRITICAL). Primaire NVD-metrics hebben voorrang.
- CVSS v4.0 wordt herkend en heeft voorrang op 3.1; de gebruikte versie en het metric-type (Primary/Secondary) worden bij de score getoond.
- De CVE Program API-fallback normaliseert JSON 5.x-metrics (`containers.cna.metrics[]` met sleutel `cvssV3_1`/`cvssV4_0`) naar hetzelfde formaat.

### Fallback-route: bugs in JSON 5.x-verwerking opgelost

De CVE Program API-fallback leverde onvolledige gegevens op; dit is gecorrigeerd en getest tegen de live-respons:

1. **Publicatiedatum**: de code las `data.timePublished` (veld uit JSON 4.x); JSON 5.x levert `cveMetadata.datePublished`. De kaart toonde "Publicatie: ?" — nu de echte datum, met `timePublished` als terugval.
2. **CWE**: de CNA levert `cweId` en een losse `description` (geen `value`), en `extractCwes` matchte uitsluitend een kaal `CWE-<n>`-string. Beide lagen gecorrigeerd: normalisatie kiest eerst `cweId`, de regex pakt nu ook `CWE-59` uit een lange omschrijving.
3. **Productnaam per CVE**: de patchregel gebruikte het product van het eerste CVE voor álle CVE's; bij een gemengde advisory (bijv. nginx + OpenSSL) stond er "patch beschikbaar (nginx 3.2.1)" bij een OpenSSL-CVE. Helper `patchLine(cve, fallbackProduct)` gebruikt het product van het eigen CVE. Ook `lessThan: "*"` (NVD-placeholder) telt niet meer als patchversie.
4. **Oudere CVE's met alleen CVSS v3.0/v2.0**: de tabel heeft twee kolommen (v4.0/v3.1) en toonde dan tweemaal "Niet beschikbaar" terwijl er wél een score was. `cvssByFamily` levert nu ook `v30`/`v20`; de advisory krijgt dan een toelichting onder de tabel, en de CVE-kaart een derde vak.

### Mislukt ophalen, productopsomming en tijdzone (ronde A t/m D)

1. **Mislukt ophalen ≠ niet patchbaar**: een CVE waarvan zowel NVD als de CVE Program API faalde, verdween voorheen stilzwijgend uit de advisory terwijl de overige CVE's gewoon gegenereerd werden; als hij wel meedraaide viel hij onder "niet-patchbaar". Nu blijft het nummer als stub (`_fetchFailed`) in de advisory met eigen teksten in Technische Details, de CVSS-tabel ("geen gegevens") en Handelingsperspectieven ("gegevens konden niet worden opgehaald"), en krijgt het een "Geen gegevens"-kaart. De statusmelding telt apart: "N opgehaald, M mislukt; advisory voor zover mogelijk gegenereerd".
2. **Alle producten in titel en aankondiging**: `benoemProducten()` somt de producten van alle CVE's op ("nginx en OpenSSL", "a, b, c e.a."); eerder heette een gemengde advisory "in nginx".
3. **Tijdzone**: `nowNl()` zette het label "(Europe/Amsterdam)" naast systeemtijdzone-waarden; nu wordt de tijd via `Intl.DateTimeFormat` met `timeZone: "Europe/Amsterdam"` en `hourCycle: "h23"` echt omgezet.
4. **KEV-regel bij stubs**: `kevStatusText()` geeft voor een niet-opgehaalde CVE `null` terug, zodat er geen misbruikclaim ("geen actief misbruik gemeld") wordt gedaan op basis van ontbrekende gegevens.

### KEV/SSVC uit de API + impact uit de CVSS-vector

- De KEV-feed (meerdere MB) is gedegradeerd tot terugval: de NVD-respons bevat de misbruikinfo al (`cisaExploitAdd`, `cisaActionDue`, `metrics.ssvcV203`). De feed wordt alleen nog opgehaald als een CVE die velden mist, en is dan nog één uur gecachet. SSVC is tevens zichtbaar als badge op de CVE-kaart.
- De standaard-impacttekst is afgeleid uit de CVSS-vector (AV/PR/UI) van de zwaarste CVE, zodat een lokale privilege-escalatie niet langer als RCE-tekst geformuleerd wordt.

### CVSS v4.0 en v3.1 in aparte vakken

De app toont en exporteert **beide CVSS-familien los van elkaar**:

- In de **advisory-output**: tabel "CVSS-scores per kwetsbaarheid" met kolommen **CVSS v4.0** en **CVSS v3.1**, één rij per CVE. Per cel: vetgedrukte score met Nederlandse ernst, eventueel het metric-type (Primary/Secondary) en de vectorstring; bij ontbreken staat er *Niet beschikbaar*.
- In de **CVE-kaarten** (UI): twee naast elkaar geplaatste vakken (`cvss-boxes`), eveneens met "Niet beschikbaar" als een familie ontbreekt.
- Selectie per familie: binnen v4.0 én binnen v3.1 heeft de **Primary** (NVD-analyse) metric voorrang op **Secondary** (CNA). De algemene prioriteit-afleiding (titel "Kritieke/Belangrijke") gebruikt de zwaarste ernst over alle opgehaalde CVE's, binnen elke CVE de nieuwste beschikbare versie (v4.0 > v3.1 > v3.0 > v2.0).

## Mogelijke uitbreidingen

- **Tweetalige advisory-brief volledig (28.11.2026):** bediening, beschrijvingen én de brief zijn nu elk tweetalig met een eigen, onafhankelijke keuze (zie "Meertaligheid"). Een derde taal (bijv. DE/FR) is per laag één woordenboektak extra; de brief-laag is daar het minst bewerkelijk bij, want de template-woorden staan compleet in `BRIEF_TEKSTEN`.
- PDF: de routes zijn er nu vier van (jsPDF-tekst, html2canvas-pro-raster met opmaak, printdialoog kaal en printdialoog met paged.js). De printtest is gedaan en goedgekeurd (28.11.2026); een verdere verfijning van de paged-layout (voetnoten, running headers met `string-set`) blijft een vrije optie, geen open punt.
- **html2canvas-pro in plaats van html2canvas (gesloten 30.11.2026):** de raster-route draait nu op de onderhouden fork, zodat het einde van de patchstroom geen openstaand risico meer is. Zie [export.md](export.md) voor de details en voor de hash-val bij een versiewissel.
- De `EXTRA_TRACKERS`-lijst is bewezen groeiend: twee naar vier patronen in twee ronden (laatste: Amazon ALAS-console en Oracle Linux, 28.11.2026). Elke distributeur met een per-CVE-URL is één regel; een patroon zonder treffers doet niet mee en kost niets. Distributeurs zonder per-CVE-URL (AlmaLinux) of met een gedeelde pagina (openSUSE via SUSE) blijven buiten beeld.

**PWA bewust gepasseerd (gesloten 28.11.2026):** de optie om de app met een service worker en een manifest installeerbaar te maken en de CDN-scripts te cachen, is geëvalueerd en niet uitgevoerd. De meerwaarde is voor deze app klein: de app zelf is volledig statisch en werkt offline behalve de API-verzoeken (NVD, CVE Program, CISA, FIRST) — en die zullen juist nóóit uit een cache moeten komen; de CVE-fetchcache en de KEV-/EPSS-cache doen dat werk al, bewust en met TTL. Een service worker vereist bovendien https of localhost, terwijl dubbelklikken (`file://`) de normale manieren van draaien zijn; de drie CDN-scripts (jsPDF, html2canvas-pro, paged.js) zijn bij uitval al netjes afwezig met terugval, dus hun caching kost geen functionaliteit. Mocht de wens er komen, dan volstaan een manifest en een service worker van dertig regels zonder enige wijziging in `app.js`.
