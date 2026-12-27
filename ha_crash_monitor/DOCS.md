# HA Crash Monitor · 0.5.1

De monitor verzamelt op Home Assistant OS (amd64 en arm64) metingen en logboeken, ook als Core niet bereikbaar is. Je opent het dashboard via Home Assistant Ingress. Bij een blokkade van de hele host stopt ook de monitor.

## Na een databasefout

Werk de bestaande app bij. Laat de app geïnstalleerd en bewaar eerst een back-up met appgegevens op een andere computer. Controleer na de update of **Opslag bevestigd** blijft doorlopen. Onder **Verbindingen & opslag** zie je de SQLite-versie, de laatste controle, het actieve bestand en hoeveel gegevens de app heeft overgenomen.

- De app leest bij het starten eerst de laatste meting en controleert de structuur met SQLite `quick_check`. De opstartcontrole krijgt zes seconden rekentijd. Als de controle dan nog loopt, probeert de app het na een minuut opnieuw op de achtergrond. Daarna volgt dagelijks een controle met een tijdslimiet van twee minuten. Een afgebroken controle geeft een waarschuwing en start geen herstel.
- Bij vastgestelde corruptie of onleesbare opstartgegevens bewaart de app de oude database met de bijbehorende bestanden op de oorspronkelijke plek. De app probeert leesbare rijen over te nemen in een nieuwe database met een schoon schema. Een beschadigde pagina kan ontbreken, ook als het aantal overgeslagen ongeldige records nul is. Overgenomen gegevens kunnen onjuist zijn. Een gat in de herstelde historie kan ook door het gegevensverlies komen.
- De app geeft het uitlezen van oude records maximaal 30 seconden. Nieuwe metingen krijgen voorrang op verdere herstelpogingen. De app houdt rekening met de beschikbare ruimte en de ingestelde reserve. Na een geslaagde SQLite-integriteitscontrole activeert hij de nieuwe map in één stap. Bij de volgende start gebruikt hij direct de laatst geactiveerde map. Na een tweede beschadiging binnen dezelfde sessie pauzeert de opslag.
- De eerste database staat in `/data/monitor.sqlite3`. De eerste opvolger staat in `/data/monitor.sqlite3.herstel-000001/monitor.sqlite3`. De opslaglimiet geldt per actieve database. Bewaarde originelen nemen extra ruimte in en worden nooit automatisch verwijderd. Ze blijven in de appgegevens en gaan niet mee in de diagnose-ZIP. Neem bij een back-up alle appgegevens mee. Een oudere versie kent de nieuwe mappen niet.
- Bij te weinig ruimte voor herstel of een onbereikbare database bij het starten blijft de live bewaking beschikbaar. De monitor bevestigt geen nieuwe opslag en verstuurt geen positieve heartbeat. Controleer de vrije ruimte, de externe back-up en eventuele schijffouten. Herstart daarna alleen de app. De monitor behandelt een volle, vergrendelde of alleen-lezen database als een opslagprobleem.
- Schrijfacties en checkpoints op de actieve database worden na elkaar uitgevoerd. De aparte achtergrondcontrole leest alleen. Dit vermijdt gelijktijdige schrijvers bij oudere SQLite-versies. De controle kan de oorzaak van een beschadiging niet vaststellen.

## Geheugenbankjes controleren

Open **Uitgebreide diagnostiek → Geheugen & beveiliging → Geheugensleuven**. De kaart toont het aantal bezette sleuven, de som van bekende capaciteiten als alle sleuven zijn uitgelezen, het geheugen bij het starten en het bruikbare RAM van Linux. Bij een groot verschil verschijnt een waarschuwing. De firmware kan een bezette sleuf melden zonder de capaciteit te kennen. Controleer bij twijfel de grootte per sleuf in het BIOS.

De app krijgt via `udev: true` alleen-lezen toegang tot de hardwaredatabase van de host. Hij leest voor deze kaart alleen de DMI-eigenschappen van het geheugen en de relevante kernelregels uit de huidige opstartsessie. De kaart toont waar beschikbaar de locatie, grootte, fabrikant, het typenummer, geheugentype en de snelheid. De inventaris laat serienummers en asset-tags weg. Ontbrekende gegevens blijven onbekend.

Je kunt de RAM-regels na een appstart ook in **Terminal & SSH** opvragen. De eerste regel zoekt de lokale naam van de geïnstalleerde app.

```sh
slug=$(ha apps | awk '/slug: .*ha_crash_monitor$/ {print $NF; exit}')
[ -n "$slug" ] && ha apps logs "$slug" --lines 500 | grep 'RAM '
```

Dit werkt ook zonder app voor zover het huidige kernellog de bezetting en het opstartgeheugen nog bevat.

```sh
ha host logs --boot 0 --identifier kernel --lines 10000 | grep -Ei 'Memory slots populated|Memory: [0-9]+K/'
free -h
```

## Wat je bij een vastloper kunt zien

Bovenaan het dashboard staan drie tijden in Nederlandse tijd. **Secundemeting** komt uit Linux. **Volledige meting** is het tijdstip van de laatste verzamelde systeemmeting. **Opslag bevestigd** is het moment waarop SQLite het opslaan van een volledige meting heeft afgerond. Bij de details zie je welke meting dat was. Het dashboard vraagt deze informatie elke vijf seconden uit het geheugen op. Vernieuwen vereist nog wel een werkende verbinding met Ingress.

- Blijft de secundemeting doorlopen terwijl de opslag achterblijft, kijk dan naar de schrijfstatus en de openstaande schijfopdrachten. De monitor doet geen extra schrijftest op de SSD. Een bevestiging door SQLite is geen hardwaretest.
- Bij een schrijffout, onvoldoende vrije ruimte, een schrijfactie vanaf vijf seconden of uitblijvende bevestiging langer dan tweemaal het ingestelde meetinterval plus vijf seconden houdt de monitor de optionele HTTPS-heartbeat tegen. De heartbeat blijft ook uit zolang er na de appstart geen bevestigde meting is. De buitenmonitor ontvangt waar mogelijk nog wel het aparte levenssignaal met de opslagstatus.
- De monitor controleert iedere seconde de CPU, beschikbaar geheugen, I/O-druk, wachtende taken en de openstaande opdrachten per schijf. Hij signaleert vanaf tien seconden onafgebroken openstaande I/O zonder waargenomen voltooiing. Dit is een aanwijzing. Linux levert hiervoor totalen per schijf en geen unieke opdracht-ID’s.
- De gewone processcan registreert maximaal twaalf zichtbare processen in wachtstand D, met PID, procesnaam en beschikbaar wachtpunt. Herhaalde waarnemingen gelden alleen bij dezelfde PID en starttijd. Bij aanhoudende I/O-wachttijd controleert een aparte taak om de twee seconden ook maximaal 4.096 afzonderlijke threads. Dit werkt los van de database. Een proces kan tussendoor hebben gewerkt. Wachtstand D op zichzelf bewijst geen schijffout.
- De interne bewaking controleert de voortgang van de achtergrondtaken. Waar het hostjournal leesbaar is, volgt een aparte taak nieuwe kernelwaarschuwingen. De normale journalcontrole blijft lopen. De app herstart de host en Core nooit automatisch.

De app houdt maximaal 300 seconden aan lichte metingen in het geheugen. Hij slaat ze gecomprimeerd op bij de normale databaseopslag, standaard iedere tien seconden. Bij een harde blokkade kunnen de laatste gegevens uit het geheugen verloren gaan. Per onderhoudsronde bewaart de app het laatste uur en tot vijf minuten vóór maximaal twaalf meetgaten binnen de ingestelde periode van maximaal zeven dagen. Bij hervatting in dezelfde sessie kunnen gebufferde meetpunten uit het meetgat alsnog beschikbaar zijn.

## Buitenmonitor op een tweede computer

Dit onderdeel is optioneel. Zonder tweede computer werken de lokale controles en de ZIP ook. De bestaande HTTPS-instellingen blijven apart bruikbaar.

1. Kies **Live bewaking → Buitenmonitor koppelen → Buitenmonitor downloaden** op een tweede computer met Python 3.10 of hoger. Voor Windows, macOS of Linux heb je geen extra Python-pakketten nodig. Laat deze computer op hetzelfde vertrouwde thuisnetwerk aan, zonder slaapstand.
2. Start het bestand met Python. Op Windows kan dat vanuit de downloadmap met `py HA-Buitenmonitor.py`. Op Linux en macOS gebruik je `python3 HA-Buitenmonitor.py`. Vul het lokale IPv4-adres van de Home Assistant-host in. Je kunt ook het routeradres en het publieke HTTPS-basisadres invullen. Gebruik geen inloggegevens.
3. Plak de getoonde privécode in **Instellingen → Apps → HA Crash Monitor → Configuratie → witness_pair**. Sla op en herstart alleen de app. Je hoeft geen heartbeat- of webhookadres in te vullen. Houd de code privé.
4. Controleer of **Gekoppeld** verschijnt en de tijden veranderen. De eerste synchronisatie van een volle dag duurt langer. Controleer of pings ook werken als er geen storing is. Sommige apparaten beantwoorden geen ping. Alleen bij daadwerkelijk beantwoorden is de test bruikbaar.
5. Stop de buitenmonitor desgewenst met Ctrl+C. Maak voor ontkoppeling het veld `witness_pair` leeg en herstart de app. Verwijder bij een uitgelekte code het lokale bestand `koppeling.txt` nadat je het programma hebt gestopt. Start opnieuw en koppel met de nieuwe code.

Elke vijf seconden test de tweede computer de opgegeven router en de HA-host via ping, Observer via HTTP-poort 4357 op /ping, Home Assistant via HTTP-poort 8123 en optioneel het publieke HTTPS-adres. Een HTTP-antwoord van Observer bevestigt dat de webserver reageert. De status van Supervisor kun je afzonderlijk op de Observer-pagina bekijken. De controles loggen geen inhoud van websites. Tegen een bestaand basisniveau kun je deze verschillen onderzoeken.

| Waarneming | Eerste controle |
| --- | --- |
| Observer antwoordt, lokaal Home Assistant niet | Core en lokale webserver |
| Alleen de publieke controle faalt | Internet, DNS en tunnel |
| Hostping werkt, beide lokale webcontroles falen | Diensten op de host en lokale filtering |
| Router antwoordt, alle hostcontroles vallen uit | Scherm van de host, netwerkverbinding en voeding |
| Levenssignaal komt binnen, bevestigde opslag blijft achter | Database, vrije ruimte en I/O |

De tweede computer bewaart zeven dagen in `HA-Crash-Monitor/metingen.sqlite3` in je persoonlijke map. De app haalt na verbinding automatisch de laatste 24 uur terug, ook de periode waarin hij zelf uitviel. Dat gebeurt op de achtergrond. Maak de ZIP na synchronisatie. De oude losse controle via `diagnostics.py` blijft werken zonder deze koppeling.

**Netwerk en privacy.** De app opent geen nieuwe poort op Home Assistant. Alleen de tweede computer luistert op zijn lokale IPv4-adres op TCP 48571. Beperk eventuele firewalltoegang tot het lokale HA-adres. Gebruik geen port forwarding. Gebruik stabiele lokale adressen, dezelfde HA-host per opslagmap en gesynchroniseerde klokken. Bij meer dan een minuut klokverschil mislukt het koppelen. Alleen IPv4-adressen uit de privéreeksen 10/8, 172.16/12 en 192.168/16 worden geaccepteerd. De numerieke meetgegevens zijn ondertekend met HMAC-SHA256 en worden onversleuteld over het LAN verstuurd. De koppelcode, adressen, procesnamen en logregels gaan niet mee in het meetbericht. Gebruik dit uitsluitend op een vertrouwd netwerk.

Je kunt de verbindingen vooraf één keer testen zonder luisterpoort of opslag met `python3 HA-Buitenmonitor.py --ha 192.168.1.20 --router 192.168.1.1 --once`. Vervang de voorbeeldadressen door je eigen adressen. Zonder `--once` blijft het programma actief. Gebruik eventueel `--public` met je eigen HTTPS-basisadres en `--folder` voor een eigen lokale opslagmap.

## Je schijven volgen

Open **Uitgebreide diagnostiek → USB & opslag**. Bij iedere schijf zie je het apparaat, de aansluiting en de beschikbare metingen. Bij USB staan ook de poort, verbindingssnelheid en driver als de host die doorgeeft. De interface toont de tijd van de bron bij een meting en de tijd van de controle bij een mislukte poging.

In het veld `smart_device` vul je alleen de gewenste waarde in.

| Waarde | Wat de monitor doet |
| --- | --- |
| `auto` | Zoekt bij het opstarten en bij wijzigingen automatisch naar interne en externe schijven. Controleert maximaal acht hele sd- en NVMe-schijven. Dit is de standaard voor nieuwe installaties. |
| `/dev/sdb` | Controleert alleen deze schijf. Een bewaarde keuze blijft geldig. Linux kan namen bij een herstart opnieuw toewijzen. Controleer het model, de grootte en de USB-poort. |
| `off` of leeg | Schakelt SMART uit. De inventarisatie van schijven, I/O en USB-meldingen blijft werken. |

Kies **Opslaan** en herstart de app als je een instelling hebt gewijzigd. Gebruik voor alle schijven `auto`. Een partitie zoals `/dev/sdb1` is ongeldig. Vul in de grafische configuratie alleen de waarde in, zonder de naam van het veld.

De eerste controle start automatisch. Daarna volgt per schijf ongeveer elke 15 minuten een nieuwe controle in een eigen achtergrondtaak. Een herkende vervanging krijgt een nieuwe controle. Het dashboard en de download gebruiken bewaarde uitkomsten. De monitor doet geen zelftests, schakelt SMART op de schijf niet in en gebruikt geen opdrachten om instellingen op de schijf te wijzigen.

- Een actuele SMART-uitslag zonder fout sluit problemen met USB, de voeding of het systeem niet uit.
- **Geen SMART-uitslag** kan onder meer komen door ontbrekende toestemming, een slapende schijf of een USB-adapter die SMART niet doorgeeft. De tekst bij de schijf geeft aan wat de monitor kon vaststellen. Een ontbrekende uitslag telt niet als schijffout.
- **Deels uitgelezen** betekent dat de bron enkele waarden kon leveren, zonder volledig oordeel. **Verouderde meting** betekent dat de gegevens niet meer actueel zijn.
- **SMART-fout** betekent dat de schijf zelf een fout aangeeft. Controleer je externe back-up. De monitor registreert de fout per schijf. Een waarschuwing kan ook wijzen op versleten flashgeheugen of slechte sectoren.
- Slijtage is het geschatte percentage van de verbruikte levensduur. De waarde kan op NVMe boven 100% uitkomen. Ontbrekende waarden blijven onbekend. ATA-tellers worden alleen geïnterpreteerd als de bron het attribuut herkent.

### SMART-verloop en waarschuwingen

Onder **USB & opslag → SMART-verloop** kies je een meetwaarde en een periode van 6 uur, 24 uur of 7 dagen. Iedere schijf heeft een eigen grafiek. Je ziet de eerste waarde meteen. Vanaf twee beschikbare waarden verschijnt de grafiek. Een ontbrekende teller blijft **Onbekend**. Alleen gemeten nullen tellen als nul.

De eerste geldige waarde per foutteller wordt de beginstand. Na een update uit 0.4.1 kan de monitor eerdere metingen uit de laatste 24 uur gebruiken als opstartsessie, aansluiting, inventaris en opgeslagen meettijd overeenkomen. Een herhaalde uitlezing met dezelfde meettijd telt één keer. Een lagere waarde begint een nieuwe reeks. Bij een ontbrekende waarde blijft de laatste geldige stand bewaard voor de volgende vergelijking.

Als een foutteller stijgt, zie je **SMART-teller gestegen** met de oude en nieuwe waarde. Gelijktijdige stijgingen van een schijf komen in één rapport. Het dashboard toont recente waarschuwingen bovenaan en bewaart ze bij **USB- en opslaghistorie**. De optionele externe gebeurtenismelding gebruikt het type `smart_increase`. De heartbeat en externe meldingen blijven uit zolang de bijbehorende velden leeg zijn.

De monitor herkent een schijf waar mogelijk aan een unieke WWN of, voor interne SATA-schijven, het serienummer. In de database en export komt hiervoor alleen een lokale schijfcode. Een USB-serienummer kan van de behuizing zijn. Bij twijfel blijft de vergelijking beperkt tot dezelfde aansluiting binnen dezelfde opstartsessie. Een andere schijf op hetzelfde Linux-pad krijgt een eigen reeks.

Bij een meetgat vergelijkt de monitor per herkende schijf de laatste geldige meting tot 30 minuten vooraf met de eerste verse meting tot 30 minuten na hervatting. Ontbreekt een kant, dan staat dat in het rapport. Een verschil vertelt je dat de teller tussen beide metingen veranderde. Het bewijst geen oorzaak van de onderbreking.

De app bewaart maximaal 6.144 meetpunten over maximaal 7 dagen, begrensd door `retention_days`. De beginstand en de laatst bekende tellerwaarden blijven apart bewaard voor maximaal 64 schijf- of aansluitcodes. Zo kan een oude beginstand zichtbaar blijven nadat het eerste meetpunt uit de grafiek is verdwenen.

## Na een storing

1. Open **Crash Monitor**. Bovenaan zie je wanneer de laatste meting binnenkwam en hoeveel onderbrekingen er in de afgelopen 24 uur waren.
2. Open **Logboeken en inhoud van de ZIP**. Controleer of de bronnen van de vorige sessies klaar zijn. Na een herstart kan het even duren voordat de Supervisor alle logs beschikbaar stelt.
3. Kies **Volledig diagnoserapport downloaden**. Je krijgt één bestand met de naam `HA-Crash-Diagnose-JJJJ-MM-DD-UUMM.zip`. Op een iPhone kun je het via Bestanden delen.
4. Begin bij `SAMENVATTING.txt`. Controleer vóór het delen welke gegevens in de ZIP staan. Herkenbare wachtwoorden, sleutels, tokens, cookies en adressen worden gefilterd. Namen, apparaatgegevens en vrije tekst kunnen nog persoonlijke informatie bevatten.

Het dashboard blijft de losse CSV, gebeurtenisrapporten en het uurarchief aanbieden. De nieuwe export gebruikt dezelfde Ingress-toegang en vereist geen Terminal-app. Er worden geen rapporten automatisch verstuurd.

## Inhoud van de ZIP

| Bestand | Wat je erin vindt |
| --- | --- |
| `SAMENVATTING.txt` en `analyse.json` | Tijdstippen in Nederland, vergelijking van onderbrekingen, meetwaarden en mogelijke aanwijzingen |
| `manifest.json` | Beschikbaarheid, opstart-ID, bron, aantal regels, beperkingen en eventueel overgeslagen detailrapporten |
| `logs/sessie-0/` t/m `logs/sessie-5/` | Huidige en maximaal vijf voorgaande sessies met de beschikbare host-, kernel-, Core- en Supervisor-logs |
| `bewaking.json`, `seconden.jsonl`, `geheugenbuffer.json` | Voortgang, opgeslagen secundemetingen en laatste geheugenbuffer. De buffer kan de opgeslagen reeks overlappen |
| `buitenmonitor.csv`, `buitenmonitor.txt` | Onafhankelijke controles van de laatste 24 uur en uitleg. Zonder koppeling bevat de CSV alleen kolomnamen |
| `metingen-24h.csv` en `grafiek-24h.json` | Individuele metingen en piekwaarden per tijdvak |
| `processen-netwerk.jsonl` | Eén momentopname per vijf minuten plus de laatste meting voor de onderzochte onderbrekingen van die dag. Onder meer processen, containers, FFmpeg, add-ons en lokale en externe verbindingen |
| `database.json` | Actieve database, SQLite-versie, controlestatus en eventueel herstelverslag met aantallen en beperkingen |
| `werkgeheugen.json` | Bezetting, modulegegevens en vergelijking met het geheugen dat Linux ziet |
| `systeem.json` en `usb-opslag.json` | Laatste status, zichtbaarheidsproblemen, USB-apparaten, schijven, beschikbare SMART-waarden en opslagmeldingen |
| `smart.json` | Actuele status, geselecteerde modus, meettijd, uitleesmethode, meldingen per poging en de controles van de afgelopen 24 uur met maximaal 1.024 records |
| `smart-trends.json` en `smart-metingen.csv` | Meetreeks per schijf, met beginstanden en veranderingen in JSON. In de CSV blijven ontbrekende meetwaarden leeg. Vergelijkingen rond meetgaten staan in `analyse.json` en `SAMENVATTING.txt`. |
| `gebeurtenissen.json` en `rapporten/` | Gebeurtenissenoverzicht, de laatste zes herstart- of onderbrekingsrapporten en detailrapporten van de afgelopen 24 uur |

## Hoe je de analyse leest

Een meetgat is de tijd tussen twee metingen. De monitor telt een onderbreking zodra er weer een meting is en het tijdsverschil groter is dan 60 seconden én drie ingestelde meetintervallen. Een lopend meetgat wordt apart getoond. De analyse vergelijkt de laatste twaalf afgeronde meetgaten binnen maximaal zeven dagen aan bewaarde metingen. Het getal bovenaan telt alle meetgaten waarvan de meting in de laatste 24 uur hervat werd.

De monitor vergelijkt de opstart-ID’s en schat de herstarttijd uit de uptime. Per onderbreking gebruikt hij maximaal dertig minuten aan voorafgaande metingen binnen dezelfde sessie. Gedateerde kernelmeldingen kunnen nog informatie geven tussen de laatste meting en de herstart. De opstartbelasting van de nieuwe sessie valt buiten de vergelijking. Ook onderhoud of een gestopte app kan een meetgat geven. Uitvalduur en oorzaak staan daarmee niet vast.

De signalen omvatten USB- en opslagmeldingen, kernelwaarschuwingen, OOM, verbindingen, de ingestelde RAM- en FFmpeg-grens, geheugendruk of I/O-druk vanaf 10%, I/O-wachttijd vanaf 10%, temperatuur vanaf 85 °C en CPU vanaf 90% bij de laatste drie metingen. Ze dienen als aanwijzingen. Herhaalde signalen worden naast elkaar gezet. Door een harde blokkade of stroomuitval kunnen de laatste logregels verloren gaan.

## Logboeken en limieten

De monitor leest de beschikbare sessies automatisch bij het opstarten via de Supervisor en gebruikt het alleen-lezen hostjournal als terugval. Hij controleert de lopende sessie opnieuw na iedere verzamelronde met een pauze van 30 seconden. Als bronnen ontbreken, probeert hij eerdere sessies na twee rondes opnieuw en daarna elke dertig rondes. De export gebruikt de lokaal bewaarde gegevens. Een lege of onbereikbare bron wist de eerder verzamelde regels niet.

Elke sessie heeft per bron ruimte voor de laatste 1.500 regels of 512 KiB, afhankelijk van welke grens eerst wordt bereikt. Voor een lopende bron worden na de eerste succesvolle controle per ronde maximaal 250 recente regels gelezen. Bij veel berichten tussen twee controles kunnen regels ontbreken. Lange regels van meer dan 4.096 tekens worden vervangen. De gefilterde logs staan gecomprimeerd in de bestaande SQLite-database, binnen het ingestelde opslagbudget van standaard 1.024 MiB. Actieve opslagdruk, de vrije-ruimtereserve en ontbrekende toegang worden in de bronstatus aangegeven.

Eén export tegelijk houdt het geheugengebruik beperkt. Detailrapporten hebben samen een leesbudget van 80 MiB uitgepakt en een tijdsbudget van 22 seconden, met maximaal 12 MiB per rapport. Herstarts krijgen voorrang. Het overzicht blijft beschikbaar als een detailrapport te groot, beschadigd of overgeslagen is. De ZIP staat uitsluitend tijdens de download in het geheugen.

## Bijwerken naar 0.5.1

Maak vooraf een externe back-up. Open **Instellingen → Apps → HA Crash Monitor** en werk de bestaande installatie bij. De slug, bestaande opties en instelling voor automatische updates blijven behouden. Een gezonde database blijft in gebruik. Controleer de nieuwe alleen-lezen toegang tot de udev-database en de status van de metingen.

### Toegang tot de schijfdienst

Sinds versie 0.4.1 vraagt de app `host_dbus` aan. Dit geeft de app toegang tot de systeembus van de host, ook als het SMART-veld leeg is. De socketmap wordt alleen-lezen gekoppeld. De bus kan technisch ook beheeropdrachten doorgeven. De monitor gebruikt uitsluitend de UDisks2-dienst om het geselecteerde apparaat op te zoeken en SMART-informatie op te vragen of te verversen. Voor ATA vraagt hij daarbij om slapende schijven met rust te laten.

Als de dienst geen bruikbare SMART-informatie biedt, kan `smartctl` bij bestaande apparaattoegang de schijf uitlezen. Voor USB-SATA is er naast SAT een tweede poging met SAT-12 wanneer de adapter een incompatibel commando meldt. Na een melding over slaapstand, een time-out of een SMART-fout stopt de controle. De monitor vraagt geen volledige hardwaretoegang, losse schrijfrechten op schijven, Docker-socket of extra Linux-capabilities aan. Sommige systeemschijven en USB-adapters geven via geen van deze methoden SMART door.

De SMART-export bevat alleen vooraf geselecteerde velden. De app slaat voor deze metingen geen serienummers, D-Bus-objectpaden of ruwe programma-uitvoer op. Controleer de overige logbestanden voor je de ZIP deelt.

## Installatie

1. Voeg de publieke GitHub-repository toe in Instellingen → Apps (of Add-ons) → App-/add-onwinkel → ⋮ → Repositories.
2. Installeer HA Crash Monitor. Er wordt lokaal een containerimage gebouwd; doe dit bij voorkeur als er voldoende geheugen beschikbaar is. Er is geen vooraf gebouwd image in versie 0.1.0.
3. Schakel **alleen voor deze app** de beveiligde modus uit (Protection mode). Dit is nodig voor `host_pid: true`. Laat deze aan als je de extra toegang niet accepteert; het dashboard zal melden dat de hostprocessen niet zichtbaar zijn. De app vraagt geen Docker-socket, volledige hardwaretoegang of externe poorten aan. De bestaande Supervisor-rechten staan hieronder beschreven.
4. Zet Starten bij opstarten aan en start de app. Open Web UI, eventueel via Zijbalk. Controleer of hostprocessen en hostjournal beschikbaar zijn.
5. Open na installatie de Web UI en test de volledige ZIP-download. Controleer in het manifest welke logbronnen beschikbaar zijn.

## Instellingen

- `interval_seconds`: 5–60, standaard 10. RAM, swap, CPU, vrije schijfruimte, thermische zones en processen.
- `retention_days`: 1–14, standaard 7. Opschoning en archivering elk uur. SQLite hergebruikt vrijgemaakte pagina's, het bestand krimpt niet automatisch.
- `ffmpeg_warning_mib`: standaard 512. Som van zichtbare FFmpeg-RSS, niet uniek toegewezen RAM.
- `memory_warning_percent`: standaard 90. Berekening op basis van MemAvailable. Waarschuwingen komen in het dashboard en worden pas opnieuw getriggerd nadat de waarde onder 85% van de ingestelde grens is geweest. Geen pushmeldingen.

## Metingen en crashrapporten

- Top 12 processen op RSS; FFmpeg apart (maximaal 16 individuele regels, totaal voor alle zichtbare FFmpeg-processen). CPU per proces: 100% = één volledige CPU-kern. RSS kan gedeelde pagina's dubbel tellen. Namen van bekende diensten zijn lokale heuristieken; commandoregels worden nooit geëxporteerd. De container-ID wordt alleen getoond als deze uit `/proc/<pid>/cgroup` afleidbaar is. Dit is geen exacte koppeling aan een camera of integratie.
- Hostjournal wordt iedere 30 seconden bevraagd; eerste keer tot zeven dagen terug, maximaal 2.000 relevante regels per journald-directory per scan. Kernelmeldingen over OOM, vastlopende taken, opslag en temperatuur worden als gebeurtenissen opgeslagen. Oude journalrecords kunnen geen eerdere meetgegevens terughalen. De zichtbaarheid is afhankelijk van de host en logretentie.
- Bij een waarschuwing of crashindicatie wordt een gecomprimeerd rapport vastgelegd met maximaal 30 minuten voorafgaande metingen (maximaal 400 samples). Een gewijzigde boot-ID wordt als herstart geregistreerd; een niet-afgesloten monitor bij dezelfde boot als onderbreking. Een geplande of handmatige herstart is niet automatisch een crash. Bij een herstart eindigt het meetvenster bij de laatste beschikbare meting, niet noodzakelijk het precieze moment van de crash.
- Maximaal 1000 gebeurtenissen met hun bijbehorende rapporten (150 zichtbaar in het dashboard). Data staat in de actieve database in `/data` en blijft behouden bij normale updates en herstarts. Maak ook een app-back-up. Verwijderen van de app inclusief data wist de historie. Bij een harde stroomonderbreking kan de laatste meting ontbreken.
- Temperatuur is de hoogste zichtbare Linux thermal zone (geen garantie dat dit de CPU is). Schijf toont het gebruik van `/data`. SMART staat apart onder **USB & opslag**.
- Er zijn geen automatische herstarts of wijzigingen aan andere integraties. De bestaande optionele FFmpeg-beveiliging staat standaard uit. Het dashboard bevat uitsluitend GET-routes en is alleen bereikbaar via het Supervisor Ingress-IP. De app vereist wel host-PID-toegang voor procesdiagnostiek; dat vergroot de impact van een eventuele kwetsbaarheid.

## Test na installatie

- Controleer na twee meetintervallen of CPU en FFmpeg-metingen zichtbaar zijn en de melding over host-PID ontbreekt.
- Controleer of een normaal actieve camera een FFmpeg-proces toont als zij FFmpeg gebruikt. Geen FFmpeg is ook mogelijk.
- Stop de app netjes en start opnieuw. Controleer of bestaande historie blijft staan. Forceer geen crash en maak geen kunstmatig RAM-tekort op de productiehost.
- Open CSV en JSON van een eventuele gebeurtenis. Een OOM-melding kan al uit eerdere hostlogs komen; een leeg meetvenster bij oude gebeurtenissen is normaal.

## 0.2.0 — instellingen en opslag

Behoudt slug en /data/monitor.sqlite3. Maak voor de update een app-back-up. Stel public_url in op je eigen HTTPS-adres; laat leeg om uit te schakelen. Geen URL of token wordt naar GitHub of andere diensten gestuurd door de monitor; alleen de geconfigureerde HTTP-doelen worden bevraagd. Lokale URL is aanpasbaar. HTTP 2xx/3xx betekent bereikbaar, geen succesvolle login; 4xx/5xx is een foutstatus, niet automatisch een Cloudflare-storing. DNS/TLS/timeouts zijn aparte categorieën. Geen redirects, geen authenticatie voor publieke probes, geen onbewerkte HTML-export. Supervisor manager-role en Core API toegang zijn toegevoegd om per add-on statistieken en gefilterde Cloudflared-logs te lezen. Deze rechten staan technisch ook beheeracties toe; de code gebruikt uitsluitend GET-verzoeken en stelt geen beheerfuncties beschikbaar. addon_diagnostics=false stopt de add-onstatistieken en afzonderlijke Cloudflared-logverzoeken, maar trekt de containerrechten niet in. Geen Docker-socket. Cloudflared-logindicaties komen uit journald en begrensde Supervisor-logverzoeken (80 regels); geen gegarandeerde tunnelstatus of volledige add-onlogs. Container-RSS is een schatting per cgroup-ID, geen uniek geheugen; aparte Supervisor-statistieken leveren add-on-namen en geheugen/CPU elke 120 seconden (maximaal 40 diensten / 35 seconden per ronde). SSD-latentie komt uit Linux diskstats, geen SMART. Temperatuur is hoogste zichtbare thermal/hwmon, niet gegarandeerd CPU.

retention_days blijft behouden (standaard 7, maximaal 14); archive_days standaard 90. Volledige verlopen UTC-uren worden in batches van 48 gecomprimeerd en transactioneel naar archive + hourly geschreven. Uurgemiddelden blijven zolang het budget ruimte biedt. Tot 1000 gecomprimeerde gebeurtenissen, belangrijke rapporten hebben voorrang; de lijst toont maximaal 150. max_storage_mib standaard 1024; SQLite paginabudget met 32 MiB marge, geen automatische VACUUM op oude DB. WAL en een reeds grotere DB kunnen fysieke limiet overschrijden; dashboard toont fysiek en logisch gebruik. Opslagdruk kan oude normale metingen verwijderen; bij min_free_mib (standaard 2048) pauzeert opslag van metingen. Historische aggregatie is geen onbeperkte garantie; oude data die 0.1.0 al verwijderde is niet terughaalbaar. Archiefdownloads in dashboard bij de laatste 48 uurarchieven; /api/hourly geeft maximaal een jaar samenvattingen.

Extern: draai op een andere continu ingeschakelde computer: python ha_crash_monitor/diagnostics.py --public https://jouw-domein --local http://HA-LAN-IP:8123/ . Laat --local weg als de machine buiten het LAN staat. JSONL wordt lokaal geroteerd (maximaal ongeveer 35 MiB); geen nieuwe poort op HA. Externe monitor moet apart geïnstalleerd worden. Geen automatisch ingrijpen of herstart van Core.


## 0.3.0 – uitgebreide diagnostiek

USB & opslag toont zichtbare fysieke schijven, USB-poort, driver, snelheid en alleen-lezen status. Kernelfouten worden uit beschikbare hostjournalen (maximaal zeven dagen, begrensd aantal regels) gehaald. Geen meldingen betekent niet dat er geen fouten zijn. Raadpleeg voor SMART de instellingen bovenaan deze pagina.

`heartbeat_url`: optioneel HTTPS GET-adres van onafhankelijk heartbeat-platform, ongeveer elke 30 s bij recente, bevestigde databaseopslag. Configureer daar een alarm bij uitblijven. `external_event_url`: optioneel HTTPS POST-adres van een extern beheerde ontvanger. Stuurt categorie, tijd, hash, RAM, FFmpeg, OOM-teller, verbindingsstatus en opslagstatus. Ruwe logs en toegangssleutels blijven lokaal. In-memory wachtrij maximaal 100; bij een harde crash kunnen nog niet verzonden berichten verloren gaan. Configureer beide adressen op een andere machine/dienst, niet op dezelfde HA-host. URL's mogen een geheime sleutel bevatten en worden niet weergegeven. De bestaande externe monitor blijft bruikbaar.

`protect_ffmpeg: false` is standaard. Alleen na twee verse metingen met >=92% RAM, >=5% geheugen-PSI en dezelfde FFmpeg boven `protect_ffmpeg_mib` (standaard 1024) kan bij inschakeling een SIGTERM worden gestuurd. PID/starttijd en RSS worden opnieuw gecontroleerd via pidfd, minimaal 15 minuten tussen pogingen. Kan een camera- of audiostream onderbreken. Geen SIGKILL, Core- of hostherstart. Geheugengroei is een indicatie, geen bewezen lek. Historie en huidige opslaglimiet blijven volgens bestaande bewaarbeleid.

De USB-historie bevat foutaantallen uit de bewaarde gebeurtenistabel en maximaal 100 recente opslaggebeurtenissen; nul is geen gezondheidsbewijs. Waarschuwingen bij aanhoudende I/O-latentie (>=100 ms gedurende 30 s met I/O-druk), hoge geheugen-PSI en bijna volle swap worden eveneens geregistreerd. De bestaande bewaarlimieten blijven van toepassing.
