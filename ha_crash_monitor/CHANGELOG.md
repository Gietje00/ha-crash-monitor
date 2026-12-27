# 0.5.1

- Bij een beschadigde SQLite-database bewaart de monitor het origineel en probeert hij leesbare metingen, logboeken, SMART-historie en rapporten in een gecontroleerde nieuwe database onder te brengen. Herstel kan onvolledig zijn.
- De app controleert de database bij de start en dagelijks. De herstelmelding, SQLite-versie en aantallen staan in het dashboard en de diagnose-ZIP. De app voert schrijfacties en checkpoints na elkaar uit.
- Bij een mislukte herstelpoging blijft live bewaking beschikbaar zonder opslag te bevestigen. Maak vooraf een externe back-up en controleer na de update of **Opslag bevestigd** doorloopt.
- Onder **Geheugen & beveiliging** zie je de bezette sleuven, beschikbare modulegegevens en bruikbaar RAM. Hiervoor vraagt de app alleen-lezen toegang tot de udev-database. Je vindt de uitkomsten ook in het app-log en in de ZIP.
- De app behoudt de bestaande slug en opties. Bewaarde originelen vallen buiten het opslagbudget van de actieve database.

# 0.5.0

- Zie in Live bewaking wanneer de laatste meting is verzameld en wanneer SQLite de opslag heeft bevestigd. Een mislukte of achterstallige opslag onderbreekt de ingestelde HTTPS-heartbeat.
- Bekijk secundemetingen, openstaande schijfopdrachten, herhaald wachtende processen, vertraagde achtergrondtaken en live kernelmeldingen. Bij de normale opslagronde bewaart de app ook de secundemetingen.
- Download de optionele buitenmonitor voor een tweede computer. Koppel die via `witness_pair` voor onafhankelijke controles om de vijf seconden en automatische synchronisatie van de laatste dag.
- Vergelijk eerdere onderbrekingen en download de lokale en onafhankelijke metingen in dezelfde diagnose-ZIP.
- Behoud de bestaande installatie, database, opties en rechten. Er is geen automatische herstart van de host of Core toegevoegd.

# 0.4.2

- Herstel de fout `external: NameError` bij externe bewaking. Heartbeat en externe meldingen blijven optioneel.
- Gebruik de eerste herleidbare SMART-stand per schijf en per teller als beginstand. Meld nieuwe stijgingen één keer per meting. Ontbrekende waarden blijven onbekend.
- Bekijk grafieken per schijf over 6 uur, 24 uur of maximaal 7 dagen en vergelijk metingen vóór en na een onderbreking.
- Voeg het SMART-verloop, de beginstanden en vergelijkingen toe aan de bestaande diagnose-ZIP. Behoud historie, instellingen, app-ID en toegangsrechten.

# 0.4.1

- Gebruik `auto` in het veld `smart_device` voor interne en externe schijven. Een bestaand schijfpad blijft één schijf volgen. Gebruik `off` om SMART uit te schakelen.
- Lees SMART via UDisks2 en waar mogelijk via smartctl met veilige USB-SATA-terugval. De app vraagt hiervoor toegang tot de systeembus via `host_dbus`.
- Bekijk per schijf de beschikbare temperatuur, slijtage, fouttellers, meettijd en Nederlandse uitleg bij ontbrekende gegevens.
- Controleer bij het opstarten en elke 15 minuten. De gewone metingen gaan onafhankelijk verder.
- Bekijk de laatste 24 uur aan SMART-controles in `smart.json` in de bestaande ZIP en de laatste bekende status voor meetgaten in de samenvatting.
- Werk de bestaande app bij om historie, instellingen, slug en automatische updates te behouden.

# 0.4.0

- Download alle beschikbare diagnostiek via één ZIP-knop bovenaan het dashboard.
- Bewaar automatisch de beschikbare host-, kernel-, Core- en Supervisor-logs van de huidige en vijf vorige opstartsessies. Ontbrekende bronnen en begrenzingen zijn zichtbaar.
- Vergelijk onderbrekingen met de voorafgaande metingen en herken terugkerende signalen. De herstarttijd staat los van de laatste meting.
- Bekijk processen, verbindingen, USB, opslag, FFmpeg en crashrapporten in hetzelfde pakket.
- Filter herkenbare geheimen en comprimeer logboeken binnen het bestaande opslagbudget.
- Bestaande historie, slug, opties en losse exports blijven behouden. Controleer de ZIP voor het delen.

# 0.3.0

- USB/UAS/SSD- en bestandssysteemfouten, apparaatinventaris, snelheid, optionele SMART, uitgebreid kerneljournaal.
- Procespieken, leeftijd, parent, swap, geheugengroei, adaptieve metingen en OOM-teller.
- Externe HTTPS-heartbeat en gefilterde gebeurtenismeldingen; optionele FFmpeg SIGTERM-bescherming (standaard uit).
- Apart diagnostiekdashboard; bestaande SQLite-tabellen, slug en instellingen blijven behouden.

# 0.2.0

- Uitgebreide Linux-I/O, swap, PSI, proces- en containerdiagnostiek, benoemde Core/add-onstatistieken en begrensde Supervisor-tunnellogcontrole.
- Lokale, Core-, Supervisor- en optionele publieke HTTP-probes, Cloudflare codes/Ray ID, gebeurtenisregistratie en gefilterde tunnelindicaties.
- SQLite-migratie met gecomprimeerde uurarchieven, gemiddelden, opslagbudget en vrije-ruimtereserve.
- Dashboard, CSV, archiefdownloads en zelfstandige externe monitor.

# 0.1.0
- Onafhankelijke monitoring met lokale SQLite-historie.
- Hostproces- en FFmpeg-diagnostiek, kernelgebeurtenissen en crashrapporten.
- Ingress-dashboard en export naar CSV/JSON.
- Geen automatische herstelacties.
