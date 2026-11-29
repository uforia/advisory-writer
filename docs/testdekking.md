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
uit de schone run (geschiedenisherstel zonder CVE-gegevens wist oude kaarten,
`_cached` buiten de opslag-JSON terwijl `_descEdit` blijft, cache-toggle zonder
inline style), de distributeurtrackers (URL-vormen van de zevendelige set,
Fedora-hash-route, Amazon-.html-vorm, Alpine-vuln-vorm, skip van mislukte CVE's,
plafond van drie regels, blok aan- en afwezigheid), de modeldatum in de
EPSS-regel en de harde timeout per fetchpoging.

## test-ui-export.js - PDF-export (secties 21-25b, 35, 46)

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
terugval.

## test-ui-net.js - netwerk en meldingen (secties 26-27, 29-34, 36-39)

Afbreekbare achtergrondverzoeken (signaaldoorifte in `fetchJson`, `AbortError`
zonder retry en zonder uitvalmarkering in beide loaders, gebundelde
achtergrondherbouw in `restoreState`, abort aan het begin van `generate`), de
printdialoog-terugval, de harde timeout per fetchpoging, de URL-schemabeveiliging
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
write-through, `aria-busy` tijdens bursts met debounce van 400 ms,
`loading="lazy"` en `referrerpolicy="no-referrer"` op de stroomschema-`<img>`), de
parallelle KEV-/EPSS-fase, de zichtbare stroomschema-weigering, de deellink-basis
op `file://` (origin `"null"` valt terug op het eigen adres) en de retry-knop na
uitval (verschijnt bij uitval, respecteert cooldown en CVE-cache, klik heft de
cooldown op, verdwijnt na een geslaagde beurt).

## test-ui-taal.js - taal en uitbreiding (secties 40-45)

De distributeurtrackers uitgebreid (Alpine/Rocky/Arch), paged.js in de
printdialoog (polyfill pagineert eerst en print pas na `pdfPagedAf`; script
zonder `Paged`-object print kaal door; beelden en script in elke volgorde met
precies een start; een CDN die niets meldt wordt na de watchdog van 4 s bevrijd;
jsDelivr-tag met sha256-SRI en `auto:false` in het printdocument), de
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
de vier bestanden parallel draaien.

## Extern geverifieerd

De `cveIds`-bundeling is op 25.11.2026 live tegen de NVD-API gecontroleerd:
onbekende nummers in een gemengde chunk geven 200 met alleen de gevonden nummers
terug, geen bundelfout. De offline tests bootsen beide takken na.
