# Beveiliging en toegankelijkheid

Terug naar de [README](../README.md).

## Beveiliging (CSP, SRI en linkvalidatie)

De app draait volledig in de browser, maar de aanvallen die overblijven zijn niet denkbeeldig: een bewerkte CVE-beschrijving is invoer die als HTML in de preview belandt, en de CDN-bestanden komen van buiten. Daarom staan er vier sloten op een rij:

- **Content-Security-Policy** in `index.html`: `default-src 'self' file:`, `script-src` alleen de eigen pagina plus cdnjs en jsDelivr, `connect-src` alleen de vier API-hosts, `object-src` en `base-uri` op `'none'`. `style-src` staat `'unsafe-inline'` toe omdat de app style-attributen zet en de printdialoog een `<style>`-blok schrijft; zonder dat verliest de printroute stilzwijgend zijn opmaak. De schemes `file:` staan erbij zodat de app ook zonder server werkt (op een `file:`-URL is de oorsprong `null` en matcht `'self'` niet).
- **SRI op alle drie de CDN-bestanden** (jsPDF, html2canvas-pro, paged.js): een gewijzigd bestand voert niet uit. De CSP bepaalt daarvóór al welke hosts mogen.
- **Geen inline script in het printdocument**: de paged.js-polyfill wordt door de parent aangemaakt en met `addEventListener` aangehangen, want een inline `<script>` of `onload=`-attribuut zou door de CSP geblokkeerd worden en de printroute zou dan ongemerkt zonder paginering doorgaan.
- **Linkvalidatie in de preview**: `mdToHtml` maakt alleen van `http(s):`, `mailto:`, relatieve en anker-URL's een koppeling; `javascript:`, `data:` en `vbscript:` worden kale tekst. De advisorytekst bevat gebruikersinvoer (beschrijvingen zijn bewerkbaar), dus dit is de tweede laag naast de CSP.

De CSP is met de hand onderhouden: een nieuwe databron of CDN betekent een regel in de policy én een test in sectie 47 van de suite, anders valt die bron stil weg.

## Toegankelijkheid en API-sleutel

- **Statusbalk:** `#status` is een live-region (`role="status" aria-live="polite"`); statusmeldingen zoals "NVD-limiet bereikt" en de voortgangsmeldingen worden nu voorlezen door een schermlezer in plaats van stilzwijgend te verschijnen. Tijdens meldingsbursts (één voortgangsmelding per voltooid CVE) krijgt de regio tijdelijk `aria-busy`; schermlezers slaan updates dan over en lezen na de meldingsstilte (400 ms) alleen de definitieve melding voor. Een **losse** melding wordt niet onderdrukt: de vlag gaat pas aan bij de tweede melding binnen dat venster. Vóór deze ronde kreeg élke melding de vlag, waardoor ook de enige melding van een beurt afhing van wat de schermlezer doet op het moment dat de vlag weer weggaat.
- **Tabs:** de knoppen Rendered/Markdown zijn toggle-knoppen met `aria-pressed`, dat bij klikken meebeweegt (naast de bestaande `active`-class); een schermlezer meldt daarmee welke weergave actief is. De `role="tab"`-variant met `aria-selected` is bewust niet gekozen: die vereist een volledige tabs-structuur (`role="tablist"`/`role="tab"`/`role="tabpanel"` met toetsnavigatie); voor twee knoppen is `aria-pressed` de passende en kleinere oplossing.
- **Labels:** de raw-textarea en de bewerkbare beschrijvingsvelden op de CVE-kaarten hebben een eigen `aria-label` (met het CVE-nummer), zodat niet alleen de `title`-tooltip de functie uitlegt.
- **Sneltoets:** Ctrl/Cmd+Enter start een generatie; de toets hangt op `document` en doet niets terwijl er al een generatie loopt, zodat een toetsaanslag geen tweede run naast de eerste zet.
- **API-sleutel:** het NVD-sleutelveld is `type="password"` met `autocomplete="off"`, zodat de sleutel niet in het scherm staat en niet door de browser wordt vooringevuld. In LocalStorage staat hij nog steeds leesbaar (de machine is de vertrouwensgrens); wie de browseropslag deelt, wist de sleutel via **Velden wissen**.
- **Regressie van de wachtwoordveld-fix:** de veldselectoren in `style.css` waren `input[type="text"], textarea, select`; een `type="password"`-veld viel daar buiten en rendert dan als wit browser-standaardveld tussen de donkere velden. `input[type="password"]` staat nu expliciet in dezelfde selectoren, met een statische test die dat bewaakt.
