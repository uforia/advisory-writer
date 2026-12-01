# Advisory Writer

Webapp die security advisories automatiseert: je voert alleen CVE-nummers in, de velden worden zo volledig mogelijk automatisch gevuld uit de publieke CVE-databases. De gegenereerde tekst volgt de briefstructuur van de voorbeeldadvisories (aanhef, aankondiging, Impact, Handelingsperspectieven & Adviezen, Technische Details, afsluiting, geadresseerden, disclaimer).

Deze app is grotendeels vibecode'd. Hij is niet bedoeld om publiek aan het internet te hangen. Zie hoofdstuk **Gebruik** hieronder.

## Gebruik

Vereist Node.js 22 of hoger voor de testsuite (`engines` in `package.json`); de app zelf draait in elke moderne browser en heeft geen build- of installatiestap.

1. Open `index.html` in een browser (of serveer de map, bijv. `python3 -m http.server 8080` en ga naar http://localhost:8080).
2. Voer één of meer CVE-nummers in (een per regel of gescheiden door komma's), bijv. `CVE-2026-123158`.
3. Klik **Ophalen & genereren** (of druk **Ctrl+Enter** / **Cmd+Enter**).
4. Controleer de opgehaalde CVE-gegevens in de kaarten.
5. Kopieer de Markdown (het klembord vereist https of localhost; op een kale `http://`-server meldt de knop netjes dat kopiëren niet lukt, de download en de PDF-routes werken dan gewoon), download het `.md`-bestand, het Word-document (`.docx`) of de PDF: **PDF exporteren** (jsPDF-tekst, direct als `.pdf`-bestand), **PDF met opmaak** (html2canvas-pro-raster van de preview, zie [docs/export.md](docs/export.md)) of met het vink **PDF via printdialoog** de browserprintdialoog met alle HTML-opmaak.

Optioneel vul je via **Tekstvelden voor de brief** (uitvouwbaar) de persoonlijke elementen in: aanhef, opening ("Graag jullie zorgvuldige aandacht..."), aankondiger(s) en -datum, bijnaam (bijv. `nginx2root`), eigen impacttekst, eigen handelingsperspectieven (één per regel, bijvoorbeeld interne systemen als AKS/RSMAN) en de geadresseerdenregel. Alles is optioneel: leeg = automatisch gegenereerde standaardtekst.

## Documentatie

De rest van de uitleg staat in `docs/`, één bestand per onderwerp.

| Document | Inhoud |
|----------|--------|
| [docs/gebruik.md](docs/gebruik.md) | Velden onthouden, live-herbouw, staatsherstel, deellink, CVE-fetchcache, bewerkbare raw en geschiedenis |
| [docs/databronnen.md](docs/databronnen.md) | Briefstructuur, automatisch gevulde velden, datapipelines, CISA KEV/SSVC, EPSS, distributeurtrackers |
| [docs/export.md](docs/export.md) | jsPDF, printdialoog met paged.js, PDF met opmaak (html2canvas-pro), Word-export (.docx), stroomschema, disclaimer |
| [docs/beveiliging.md](docs/beveiliging.md) | CSP, SRI, linkvalidatie, toegankelijkheid en de API-sleutel |
| [docs/ontwikkeling.md](docs/ontwikkeling.md) | Preview-renderer, referenties, meertaligheid, geverifieerde bugfixes, open opties |
| [docs/testdekking.md](docs/testdekking.md) | Dekking per testsectie |

## Bestanden

- `index.html` — UI (invoer, uitvouwbare tekstvelden, CVE-kaarten, preview/raw-tabs, JSON-, Word-, PDF-, PDF-met-opmaak- en Deellink-knop met vink "PDF via printdialoog", knop "Velden wissen", labelveld eigen naam naast de geschiedenisdropdown; a11y: aria-live-statusbalk, aria-pressed-tabs, aria-labels, API-sleutelveld `type="password"`; inline SVG-favicon; twee CDN-scripts (jsPDF en html2canvas-pro) vóór app.js, beide async geladen en SRI-gepind met `crossorigin`; het pagedjs-script laadt niet hier maar in het print-iframe)
- `style.css` — styling (donker thema; wit "document"-blok voor de preview; CVSS-vakken)
- `app.js` — ophalen (met CVE-fetchcache), normaliseren, Markdown-generatie (advisorytemplate), mini-renderer, disclaimer-inladen, KEV/SSVC, EPSS, beschrijvings-, interface- en brieftaalkeuze (woordenboeken `UI_TEKSTEN` met `T()`/`vertaalUi()` en `BRIEF_TEKSTEN` met `B()`/`briefTaal()`), PDF-export (jsPDF-download, html2canvas-pro-raster en printdialoog-terugval met paged.js), Word-export (eigen store-only ZIP met de acht OPC-delen, zonder extra CDN), veldgeheugen, staatsherstel, bewerkbare raw en geschiedenis (LocalStorage), sneltoets Ctrl/Cmd+Enter
- `disclaimer.md` — optioneel disclaimertekstbestand (wordt automatisch opgepakt; voorbeeldtekst). Staat bewust in `.gitignore`: het is gebruikersconfiguratie, geen onderdeel van de app. Een verse clone heeft het dus niet en draait op de ingebouwde standaardtekst; wil je het voorbeeld, maak het bestand zelf aan (inhoud: `DEFAULT_DISCLAIMER` in `app.js`).
- `docs/gebruik.md`, `docs/databronnen.md`, `docs/export.md`, `docs/beveiliging.md`, `docs/ontwikkeling.md` — de uitgebreide uitleg, gesplitst uit deze README (1 december 2026). De verhuizing is tekstverplaatsing: elke sectie staat in precies één bestand, en de suite bewaakt dat (`test/test-ui-net.js`, sectie 51).
- `test/test-cvss.js` — offline unittest voor de CVSS-parsing (draait onder `node:test`: `npm test`). Het aantal cases staat nergens meer hardcoded: de runner rapporteert het zelf in de samenvatting (`tests N`); het TAP-totaal is het aantal cases uit de testbestanden plus de ouder-tests die de TAP-teller als test meerekent (op dit moment vier: één per UI-bestand). De UI-suite heeft bovendien per bestand een ondergrens-borg die faalt als er cases verdwijnen
- `test/test-ui.js` + `test/test-ui-export.js` + `test/test-ui-net.js` + `test/test-ui-taal.js` — offline unittest voor de overige UI-logica, sinds 29.11.2026 gesplitst in vier bestanden die elk via `test/harness.js` (gedeelde DOM-stub, sandbox met `TIJD_SCHAAL`, `check`/`cases` en `registreerSuite`) een eigen verse app-instantie openen: de kern (secties 1-20), PDF-export (21-25b, 35, 46), netwerk & meldingen (26-27, 29-34, 36-39, 51-53) en taal & uitbreiding (40-45). De sectienummers lopen door over de bestanden; tussen de bestanden staat alle staat schoon. Wat elke sectie afdekt staat in **`docs/testdekking.md`**
- `docs/testdekking.md` — de dekking per sectie, plus de tijdschaal en de live geverifieerde NVD-bundeling
- `.editorconfig` — inspringing (2 spaties), regeleinden (LF) en UTF-8 als afspraak voor elke editor
- `tools/lint.js` + `eslint.config.js` — de lintstap achter `npm run lint`. `tools/lint.js` heeft nul afhankelijkheden en doet drie dingen: `node --check` per bestand, het `__api`-contract tegen de top-level declaraties in `app.js`, en een controle op top-level declaraties die nergens gebruikt worden. Daarna draait `eslint .` met `eslint.config.js` (flat config, ESLint 10): die vangt ook een vergeten `await`, een ongebruikte lokale variabele en een globale die niet bestaat. eslint staat als **devDependency** in `package.json`; de app zelf houdt nul runtime-afhankelijkheden, maar de CI doet daardoor wel een `npm ci`.
- `.npmrc` — zet `include=dev`. Nodig op machines waar `omit=dev` in de npm-configuratie staat: zonder dit bestand ruimt een gewone `npm install` de devDependencies op en is `eslint` daarna weg.

