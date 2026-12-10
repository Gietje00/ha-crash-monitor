# HA Crash Monitor · 0.1.0

Lichtgewicht diagnose-app voor Home Assistant OS (amd64/arm64). De app verzamelt Linux-hostmetingen onafhankelijk van Home Assistant Core. Het dashboard wordt via de beveiligde Home Assistant Ingress aangeboden; als Core niet bereikbaar is, kan het dashboard ook onbereikbaar zijn terwijl de metingen doorgaan. Bij uitval van de gehele host stopt ook de monitor.

## Direct installeren

[![Voeg HA Crash Monitor toe aan Home Assistant](https://my.home-assistant.io/badges/supervisor_add_addon_repository.svg)](https://my.home-assistant.io/redirect/supervisor_add_addon_repository/?repository_url=https%3A%2F%2Fgithub.com%2FGietje00%2Fha-crash-monitor)

Klik op de blauwe tegel, bevestig het toevoegen van de repository en kies daarna **Installeren** bij HA Crash Monitor in de app-/add-onwinkel.

## Installatie
1. Voeg de publieke GitHub-repository toe in Instellingen → Apps (of Add-ons) → App-/add-onwinkel → ⋮ → Repositories.
2. Installeer HA Crash Monitor. Er wordt lokaal een containerimage gebouwd; doe dit bij voorkeur als er voldoende geheugen beschikbaar is. Er is geen vooraf gebouwd image in versie 0.1.0.
3. Schakel **alleen voor deze app** de beveiligde modus uit (Protection mode). Dit is nodig voor `host_pid: true`. Laat deze aan als je de extra toegang niet accepteert; het dashboard zal melden dat de hostprocessen niet zichtbaar zijn. Er zijn geen Docker-socket, Supervisor-beheertoken, full_access, externe poorten of herstelacties ingesteld.
4. Zet Starten bij opstarten aan en start de app. Open Web UI, eventueel via Zijbalk. Controleer of hostprocessen en hostjournal beschikbaar zijn.
5. Na een eventuele crash: open Gebeurtenissen en download Rapport JSON. CSV bevat de laatste 24 uur. Op iOS kun je de JSON ook uit het tekstvak kopiëren. Verwijder gevoelige informatie voordat je rapporten deelt.

## Instellingen
- `interval_seconds`: 5–60, standaard 10. RAM, swap, CPU, vrije schijfruimte, thermische zones en processen.
- `retention_days`: 1–14, standaard 7. Daarnaast maximaal circa 120.000 metingen, met opschoning elk uur. SQLite hergebruikt vrijgemaakte pagina's, het bestand krimpt niet automatisch.
- `ffmpeg_warning_mib`: standaard 512. Som van zichtbare FFmpeg-RSS, niet uniek toegewezen RAM.
- `memory_warning_percent`: standaard 90. Berekening op basis van MemAvailable. Waarschuwingen komen in het dashboard en worden pas opnieuw getriggerd nadat de waarde onder 85% van de ingestelde grens is geweest. Geen pushmeldingen.

## Metingen en crashrapporten
- Top 12 processen op RSS; FFmpeg apart (maximaal 16 individuele regels, totaal voor alle zichtbare FFmpeg-processen). CPU per proces: 100% = één volledige CPU-kern. RSS kan gedeelde pagina's dubbel tellen. Namen van bekende diensten zijn lokale heuristieken; commandoregels worden nooit geëxporteerd. De container-ID wordt alleen getoond als deze uit `/proc/<pid>/cgroup` afleidbaar is. Dit is geen exacte koppeling aan een camera of integratie.
- Hostjournal wordt iedere 30 seconden bevraagd; eerste keer tot zeven dagen terug, maximaal 500 relevante regels per journald-directory per scan. Kernelmeldingen over OOM, vastlopende taken, opslag en temperatuur worden als gebeurtenissen opgeslagen. Oude journalrecords kunnen geen eerdere meetgegevens terughalen. De zichtbaarheid is afhankelijk van de host en logretentie.
- Bij een waarschuwing of crashindicatie wordt een gecomprimeerd rapport vastgelegd met maximaal 30 minuten voorafgaande metingen (maximaal 400 samples). Een gewijzigde boot-ID wordt als herstart geregistreerd; een niet-afgesloten monitor bij dezelfde boot als onderbreking. Een geplande of handmatige herstart is niet automatisch een crash. Bij een herstart eindigt het meetvenster bij de laatste beschikbare meting, niet noodzakelijk het precieze moment van de crash.
- Maximaal 150 gebeurtenissen met hun bijbehorende rapporten. Data staat in `/data/monitor.sqlite3`, blijft behouden bij normale updates en herstarts. Maak ook een app-back-up. Verwijderen van de app inclusief data wist de historie. Bij een harde stroomonderbreking kan de laatste meting ontbreken.
- Temperatuur is de hoogste zichtbare Linux thermal zone (geen garantie dat dit de CPU is). Schijf is het bestandssysteem van `/data`. Geen SMART-meting.
- Er zijn geen automatische herstarts, geen procesbeëindiging en geen aanpassingen aan andere integraties. Het dashboard bevat uitsluitend GET-routes en is alleen bereikbaar via het Supervisor Ingress-IP. De app vereist wel host-PID-toegang voor procesdiagnostiek; dat vergroot de impact van een eventuele kwetsbaarheid.

## Test na installatie
- Controleer na twee meetintervallen of CPU en FFmpeg-metingen zichtbaar zijn en de melding over host-PID ontbreekt.
- Controleer of een normaal actieve camera een FFmpeg-proces toont als zij FFmpeg gebruikt. Geen FFmpeg is ook mogelijk.
- Stop de app netjes en start opnieuw. Controleer of bestaande historie blijft staan. Forceer geen crash en maak geen kunstmatig RAM-tekort op de productiehost.
- Open CSV en JSON van een eventuele gebeurtenis. Een OOM-melding kan al uit eerdere hostlogs komen; een leeg meetvenster bij oude gebeurtenissen is normaal.

## Repository
Voeg https://github.com/Gietje00/ha-crash-monitor toe aan de Home Assistant-appwinkel. Er is geen HACS-kaart in deze versie; dit is de zelfstandige add-on.

```sh
python -m unittest discover -s tests -v
```
