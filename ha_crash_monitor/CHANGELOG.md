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
