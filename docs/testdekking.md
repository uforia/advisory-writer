# Testdekking per sectie

De UI-suite is op 29.11.2026 gesplitst in vier bestanden plus een gedeelde
harness. De sectienummers lopen door over de bestanden; dit document beschrijft
per sectie wat er wordt afgedekt. `npm test` draait de vijf testbestanden
expliciet (zie `package.json`); `node --test test/` werkt niet op Node 24, dat
een kale mapnaam als module-entry opvat.

## test/harness.js (gedeelde infrastructuur)

DOM-stub met gecachete elementen (app en tests delen dezelfde objecten),
geregistreerde event-handlers, `classLog` voor classList-operaties, in-memory
localStorage/sessionStorage, een sandbox met `TIJD_SCHAAL` (elke timer die
`app.js` plant verloopt in een tiende van de tijd), de `check`/`cases`-verzamelaar
en `registreerSuite` (een ouder-test per bestand, een TAP-subtest per case, plus
een ondergrens-borg). De app stelt zijn interne API beschikbaar via
`globalThis.__api`, maar alleen als de harness voor het laden
`globalThis.__ADVISORY_WRITER_TEST__` zet; de namenlijst staat daardoor in
`app.js` zelf, naast de functies die hij noemt.

## test-ui.js - kern (secties 1-20)

Pure functies en de generatieketen: `maxSeverity`, CNA-normalisatie (inclusief de
volledige JSON 5.x-fallbackroute met publicatiedatum, CWE en product), patchregel
per product, `lessThan: "*"`, KEV/SSVC-statussen, impactafleiding uit de
CVSS-vector, `buildMarkdown` (titel met productopsomming, patch- en misluktregels,
CVSS-tabel, gegroepeerde referenties), referentieplafond en -dedupe, tijdnotatie
(Intl, Europe/Amsterdam), onderscheid tussen mislukt ophalen en onbekend,
CVE-status, ongeldige tokens, de NVD-stap (cache-bewuste netwerkset, stapgrootte
op netwerkcalls), 429/503-behandeling met statusafhankelijke retry (4xx permanent,
5xx drie pogingen), de CVE-fetchcache inclusief "vers ophalen", de geschiedenis
(dedup, plafond, herstel met veldsnapshots, terugval op ouder item, wissen en
dropdownkeuze), CVE-invoeropschoning, de voortgangsmelding, de herkenningshint bij
ongeldige invoer, het gecentraliseerde knopsherstel van `generate()` (alle vijf
knoppen weer bedienbaar na een onverwachte fout en na een volledige
ophaalmislukking), de a11y-attributen (aria-live, aria-pressed met klikgedrag,
aria-labels, API-sleutelveld `type="password"`), de mini-renderer `mdToHtml`
(koppen, lijsten, tabellen, inline-opmaak, autolink met punctuatie buiten de
koppeling, escaping, codeblok, blockquote), de print-PDF-onderdelen
(paginanummers en lopende kop via `@page`-margeboxen, koptekst-striping,
iframe-opruiming via `afterprint` met vangnet-timeout), de favicon, de cosmetica
(geschiedenisherstel zonder CVE-gegevens wist oude kaarten,
`_cached` buiten de opslag-JSON terwijl `_descEdit` blijft, cache-toggle zonder
inline style), de distributeurtrackers (URL-vormen van de zevendelige set,
Fedora-hash-route, Amazon-.html-vorm, Alpine-vuln-vorm, skip van mislukte CVE's,
plafond van drie regels, blok aan- en afwezigheid), de modeldatum in de
EPSS-regel en de harde timeout per fetchpoging.

## test-ui-export.js - PDF-export (secties 21-25c, 35, 46)

De jsPDF-export: de markdown-regelconverter, de routeknop jsPDF/printdialoog
inclusief vink en ontbrekende CDN, de CDN-scriptvolgorde, de async-lading en de
SRI-pin, het vink buiten het geschiednissnapshot, de gedeelde kop-helper
`pdfKoptekst` (striping, afkapping op 90 tekens met ellipsis) en de layoutloop van
`exportPdfJsPdf` tegen een namaak-jsPDF (paginering bij overloop, lopende kop en
paginanummer op elke pagina, weeskopbescherming, bestandsnaam). Verder de eigen
naam per geschiedenisregel, de optionele stroomschema-afbeelding (notatie,
positie onder de adviezen, `<img>` in de preview, `bijschrift: url` in de
tekstexport, geschiednissnapshot, HTML/CSS-bedrading), de html2canvas-export "met
opmaak" (terugvallen zonder CDN en bij een mislukte tekening, verborgen kopie op
vaste breedte, repen per A4-pagina, lopende kop en paginanummers, `-opmaak.pdf`,
knop op slot tijdens de run, finally-opruiming van de verborgen kopie, de
jsPDF-constructors met alleen bestaande opties), de stub-hygiene rond de gedeelde
preview-stub, het beeldwachten van de printdialoog (ladende afbeeldingen worden
afgewacht, `error` laat door, de cap van 3 s redt bij een plaatje dat nooit laadt,
dubbele load-events drukken precies een keer af), de plaatjeswacht voor de
raster-PDF, de weeskopbescherming op de repengrens (kopposities via
`querySelectorAll`/`offsetTop`, som van de repen is de canvashoogte) en de
blokknip op de repengrens: een blok dat de grens snijdt schuift volledig naar de
volgende pagina, een blokknippunt ver onder de grens levert geen halflege pagina
op (ondergrens op de halve pagina), en de oude weeskopbescherming blijft als
terugval. Sectie 25c zet de canvaslimiet vast: een foto boven de grens van
16.000 px geeft de eigen melding `pdf.h2c-tehoog` en de printdialoog als
terugval, en de schaal zakt mee met de gemeten hoogte van de verborgen kopie.

## test-ui-net.js - netwerk en meldingen (secties 26-27, 29-34, 36-39, 51)

Afbreekbare achtergrondverzoeken (signaaldoorifte in `fetchJson`, `AbortError`
zonder retry en zonder uitvalmarkering in beide loaders, gebundelde
achtergrondherbouw in `restoreState`, abort aan het begin van `generate`), de
printdialoog-terugval, de harde timeout per fetchpoging (inclusief het
annulerende pad: met `AbortSignal.timeout` gaat het timeoutsignaal mee naar
`fetch`, een afgaand timeoutsignaal levert de timeoutfout zonder retry, en
zonder `AbortSignal.any` wint het signaal van de aanroeper zodat een
achtergrondrun afbreekbaar blijft), de URL-schemabeveiliging
van het stroomschemaveld (`http(s)`, relatief en `data:image/...` toegestaan;
`javascript:`, `blob:` en `ftp:` laten de regel vallen), het gebundelde
NVD-ophalen (`fetchNvdBatch`, een `cveIds`-verzoek per chunk van 20, terugval per
nummer met CVE-Program-backstop), de klembordguard van de kopieerknop, de
uitval-cooldown van KEV en EPSS (geen nieuwe poging binnen de periode, wel na
kunstmatig verloop via `kevKoelUit`/`epssKoelUit`), de compacte opslag van
CVE-records (`compactAdvisory`: exact de sleutels die bouwer en kaart nodig
hebben, referenties gekapt op zes met Vendor Advisory en Patch eerst,
beschrijvingen tot eerste plus Engelse, analytische ruis vervallen, hercompactie
als no-op, identieke `buildMarkdown`-output voor en na compactie), de
nitjes-ronde (`escHtml` in `mdToHtml`, veldgeheugen met een in-memory kopie en
write-through, `aria-busy` pas bij de tweede melding binnen het venster met
debounce van 400 ms, de foutstaat
van de statusbalk als klasse `error` in plaats van een inline kleur,
`loading="lazy"` en `referrerpolicy="no-referrer"` op de stroomschema-`<img>`), de
parallelle KEV-/EPSS-fase, de zichtbare stroomschema-weigering, de deellink-basis
op `file://` (origin `"null"` valt terug op het eigen adres) en de retry-knop na
uitval (verschijnt bij uitval, respecteert cooldown en CVE-cache, klik heft de
cooldown op, verdwijnt na een geslaagde beurt).

Sectie 51 dekt twee afwerkingen uit de verbeterlijst. De sneltoets Ctrl/Cmd+Enter
hangt als één `keydown`-handler op `document`: Enter zonder modifier genereert
niet, Ctrl+Enter start een generatie en houdt de standaardactie tegen, en terwijl
er al een generatie loopt doet de toets niets (geen tweede run naast de eerste).
Daarnaast bewaakt de sectie de README-splitsing: `README.md` heeft nog maar drie
secties (Gebruik, Documentatie, Bestanden), blijft onder de 20 kB, linkt alle vijf
`docs/`-bestanden, elk docs-bestand begint met een kop, linkt terug en bevat de
verhuisde tekst, en de tweeëntwintig verhuisde sectiekoppen staan elk precies één
keer.

## test-ui-taal.js - taal en uitbreiding (secties 40-50)

De distributeurtrackers uitgebreid (Alpine/Rocky/Arch), paged.js in de
printdialoog (polyfill pagineert eerst en print pas na `pdfPagedAf`; script
zonder `Paged`-object print kaal door; beelden en script in elke volgorde met
precies een start; een CDN die niets meldt wordt na de watchdog van 4 s bevrijd;
jsDelivr-tag met sha256-SRI en `auto:false`, en sinds de CSP geen inline
`<script>` of inline `onload=` meer: de parent maakt het scriptelement aan en
hangt het met `addEventListener` aan het printdocument), de
beschrijvingstaal (`kiesBeschrijving`: exact, dan streektaal, dan hoofdtalig, dan
Engels, dan de eerste; `taalVoorkeur` volgt het veld en bij "auto" de
browsertaal), de volledige interfacetaal (`#ui-taal`, `T()` met
placeholder-vulling en valroute, `vertaalUi()` op statieveel, titels, aria en
html-taal, CVE-status en kaarten in de gekozen taal, woordenboekstatussen die bij
een taalwissel worden herschreven, de change-handler die direct vertaalt), de
EXTRA_TRACKERS-groei (ALAS-console en Oracle: herkenning met dedup per naam,
vreemd-CVE- en valse-vormenfilter, volgorde achter de vaste zeven,
compactiebehoud, noeming in de footer in beide talen) en de tweetalige brief
(`#brief-taal` als vaste keuze zonder browser, `briefTaal()` en `B()`, een
volledig Engelstalige `buildMarkdown` naast de byte-voor-byte behouden
NL-standaard, de KEV-regel die de brieftaal volgt, sleutelgelijkheid van beide
briefwoordenboeken, de brieftaal in het geschiednissnapshot).

Sectie 46 zet de datumomzetting vast: één functie `datumNaarTekst` met drie
ingangen (`nlDate`, `briefDatum`, `kaartDatum`), de handmatige omzetting van
`dd-mm-jjjj` en van de ISO-vorm uit NVD (ICU-onafhankelijk, en zonder de
UTC-verschuiving van `new Date("2026-11-05")`), `null` bij onzin, en de kaart
zelf: de kopbadge toont het vertaalde ernstlabel in plaats van de rauwe
NVD-waarde, en de publicatiedatum volgt de interfacetaal. Sectie 47 borgt de
Content-Security-Policy in `index.html`: de vier API-hosts en de twee CDN's, de
`file:`-schemes (de app werkt ook zonder server), `object-src`/`base-uri` op
`'none'` en geen `'unsafe-inline'`/`'unsafe-eval'` in `script-src`.

Sectie 48 dekt de diff tegen een eerdere versie: de LCS op regelniveau lijnt een
gewijzigde regel uit als weg+bij tussen de gelijke regels (in plaats van twee
losse blokken), gelijke teksten geven uitsluitend gelijk-regels, een toegevoegde
regel achteraan is één bij-regel, tekst zonder gemeenschappelijke regels geeft weg
en bij, en boven de 600 regels blijft de terugval bruikbaar. `diffDoel` kiest de
geselecteerde geschiedenisregel en anders de nieuwste regel die van de tekst op
het scherm afwijkt.

Sectie 49 dekt de controle vóór verzenden: een versie in de brief die afwijkt van
het versieveld is een fout, een nummer in de brief zonder opgehaalde gegevens is
een waarschuwing (en geen fout), actief misbruik dat de brief niet noemt is een
fout die verdwijnt zodra de KEV-merker in de tekst staat, en de merkers staan in
`BRIEF_TEKSTEN` van beide talen met de geruststellende merker die geen deelstring
is van de actieve.

Sectie 50 dekt het verversen van KEV/EPSS: zonder CVE-gegevens alleen een melding
en geen crash, en de knop staat in de pagina en is in beide talen vertaald.

Sectie 51 dekt de sneltoets Ctrl/Cmd+Enter en de README-splitsing: één
keydown-handler op `document`, Enter zonder modifier genereert niet, Ctrl+Enter
wel (en houdt de standaardactie tegen), een lopende generatie laat de toets niets
doen, README houdt alleen Gebruik/Documentatie/Bestanden over, de index linkt de
vijf docs-bestanden, elk doc begint met een kop en linkt terug, de tweeëntwintig
verhuisde secties staan elk precies één keer, en de zwaarste onderwerpen staan in
hun eigen bestand.

Sectie 52 dekt de verbeterronde V1, V3, V4, V5 en V6. V1: de KEV-lijst staat in
`localStorage` onder `advisory-writer:kev-v2` met een TTL van 24 uur, een
geslaagde laadbeurt schrijft de compacte vorm `[id, datum]` weg en `clearKevCache`
haalt hem er weer uit. V3: de deellink draagt `ref` en `versie` mee, de
standaardversie 1.0 en een leeg nummer blijven weg, en de app leest beide
parameters bij het openen. V4: `bevatEenVan` is hoofdletterongevoelig, een
herschreven misbruikzin geldt als vermelding en een ontkenning niet als
bevestiging. V5: de JSON-exportknop staat in de pagina, de handler schrijft de
compacte vorm en de knop is in beide talen vertaald. V6: `wachtOpPlaatjes` geeft
`"klaar"` of `"traag"` terug, beide PDF-routes melden een verstreken cap, en de
helper is direct getest (geen beelden, en een beeld dat niet laadt).

Sectie 53 dekt de Word-export (.docx), punt 18 uit de open lijst. De checks
volgen de keten van onderaf: `crc32` tegen de bekende waarde voor `123456789`
(0xCBF43926), `utf8Bytes` voor één-, twee-, drie- en vier-byte tekens, `xmlEsc`
op de vijf HTML-tekens plus een stuurteken, `mdKaal` op beeld en koppeling, en
`docxRuns` op de splitsing in vet-, cursief- en coderuns (inclusief geneste
opmaak als `*Let op: **9.8***`, waarbij vet binnen cursief twee vlaggen houdt).
Daarna het pakket zelf:
`buildDocx` levert een bytestroom met de ZIP-handtekening, de document-XML bevat
`Kop1`, een `numPr`-opsomming, een `w:tbl`, het CVE-nummer, het stroombeeld als
bijschrift en een vet-run, en de `sectPr` staat als laatste kind van de body. Het
belangrijkste is de terugleescontrole: een eigen parser loopt de centrale map af,
controleert per entry de lokale-kop-handtekening en herberekent de CRC over de
data. Daarmee is de boekhouding (offsets, lengtes, CRC's) gedekt, wat een
ZIP-lezer als eerste controleert. Tot slot de bedrading: de knop staat in
`index.html`, de handler is aangehangen, de knop valt in dezelfde route als de
PDF-knoppen op slot en weer vrij, de bestandsnaam eindigt op `.docx`, beide talen
kennen de sleutels, en een klik levert de statusmelding (en zonder tekst doet hij
niets).

## test-cvss.js

De CVSS-scorer: v3.1- en v4.0-parsing, vectoropbouw, severity-mapping en de
tabelweergave. Ongewijzigd sinds de splitsing.

## Tijd

De tijdkritische cases (plaatjeswacht, paged-watchdog, printvertraging,
aria-busy-debounce) wachten niet op de echte klok: de sandbox schaalt elke timer
van `app.js` met `TIJD_SCHAAL` (0,1), zodat de 3-s-cap in 300 ms verloopt en de
watchdog van 4 s in 400 ms. De tijdpaden zelf blijven volledig getest; met
`TIJD_SCHAAL = 1` draait alles op echte tijd. Live gemeten: 28.11.2026 3,9 s
totaal (UI-suite 3,8 s), na de splitsing op 29.11.2026 2,2 s bij 345 tests omdat
de vier bestanden parallel draaien; na de ronde van 30.11.2026 (canvaslimiet,
annulerende timeout, foutklasse) 352 tests. De ronde van 1.12.2026 (de acht
kleinere punten plus de CSP) voegde twaalf cases toe in `test-ui-taal.js`
(secties 46 en 47) en twee in `test-ui.js` (linkvalidatie in `mdToHtml`), en de
ronde van 2.12.2026 (diff, controle, KEV/EPSS verversen) nog eens veertien in
`test-ui-taal.js` (secties 48-50), waarmee de suite op 387 komt. Daarna volgden
de sneltoets en de README-splitsing (tien cases in `test-ui-net.js`, sectie 51)
en de verbeterronde V1/V3/V4/V5/V6 (veertien cases, sectie 52), waarmee de suite
op 411 staat. Daarna kwam de Word-export (punt 18) met vijftien cases in
`test-ui-net.js` (sectie 53); samen met de correcties uit de tussenrondes staat
de suite daarmee op 438. De hyperlinkronde voegde zes cases toe (444), de
r-namespace-fix één (445), en de cursiefronde drie: `docxRuns` op één asterisk,
`docxRuns` op vet binnen cursief, en de XML-controle op `<w:i/>` en `<w:b/><w:i/>`
samen (448). De underscoreronde voegde er drie toe: `mdToHtml` op `_cursief_`
en `__vet__` met de woordgrens (`snake_case` blijft een naam), `docxRuns` op
dezelfde vormen, en `mdKaal` op het strippen daarvan — waarmee de suite op 451
staat. De laatste vijf rondes zijn nog niet opnieuw op tijd gemeten.

## Extern geverifieerd

De `cveIds`-bundeling is op 25.11.2026 live tegen de NVD-API gecontroleerd:
onbekende nummers in een gemengde chunk geven 200 met alleen de gevonden nummers
terug, geen bundelfout. De offline tests bootsen beide takken na.
