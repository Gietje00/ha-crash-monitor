"""Local-only, single-flight diagnostic ZIP. No external traffic or temporary log files."""
import csv
import io
import json
from datetime import datetime
import threading
import time
import zipfile
import zlib

import analysis
import logbook
import smart
import trends
import watch
import witness

MIB = 1024 * 1024
REPORT_LIMIT = 12 * MIB
REPORT_BUDGET = 80 * MIB
VERSION = "0.5.1"


def encode(value):
    return json.dumps(logbook.safe(value), ensure_ascii=False, allow_nan=False, separators=(",", ":")).encode()


def smart_text(row, historical=False):
    reason = row.get("reason", row.get("state"))
    message = smart.MESSAGES.get(reason, "Geen SMART-uitslag beschikbaar.")
    if historical and reason == "disabled":
        message = "SMART was uitgeschakeld."
    fields = [row.get("device", "SMART"), message]
    if row.get("measured_ts"):
        fields.append("gemeten " + analysis.local(row["measured_ts"]))
    elif row.get("ts"):
        fields.append("controle " + analysis.local(row["ts"]))
    for key, label, unit in (("temperature_c", "temperatuur", " °C"),
                             ("percentage_used", "geschat verbruikte levensduur", "%"),
                             ("bad_sectors", "slechte sectoren", ""), ("media_errors", "mediafouten", "")):
        if row.get(key) is not None:
            fields.append(f"{label} {row[key]}{unit}")
    if row.get("device", "").startswith("sd"):
        for key in ("188", "199"):
            fields.append(f"{trends.COUNTERS[key]} {(row.get('attributes') or {}).get(key, 'onbekend')}")
    return logbook.clean_line(" · ".join(fields))


def summary(result, snapshots, issues, health, series, progress=None, memory=None):
    lines = [
        f"HA Crash Monitor {VERSION}  |  {analysis.local(result['ts'])}",
        "Tijden in Europe/Amsterdam. Meetbestanden gebruiken Unix-tijd in seconden.",
        "", f"Onderbrekingen afgelopen 24 uur: {result['count_24h']}",
        f"Vergeleken: {len(result['incidents'])} van {result['total']} meetgaten langer dan "
        f"{result['threshold_s']} seconden sinds {analysis.local(result['from'])}.",
        result["note"],
    ]
    if result["active_since"]:
        lines.append("Laatste meting verouderd: " + analysis.local(result["active_since"]))
    lines.extend(["", *result["patterns"]])
    if progress:
        def stamp(value):
            return analysis.local(value) if value else "onbekend"
        database = progress.get("database", {})
        if database:
            lines.extend(["", "DATABASE", "SQLite " + database["sqlite"],
                          "Laatste controle  " + stamp(database.get("checked_at")) + " · " + database["check"],
                          "Zie database.json voor het actieve bestand en de eventuele herstelgegevens."])
            report = database.get("recovery")
            if report:
                lines.extend(["Nieuwe database in gebruik sinds " + stamp(report["ts"]),
                              f"Overgenomen metingen  {report['copied'].get('samples', 0)}",
                              f"Overgenomen gebeurtenissen  {report['copied'].get('events', 0)}",
                              "Het beschadigde origineel is bewaard. Controleer de externe back-up."])
        if memory:
            def gib(amount):
                return f"{amount / 2**30:.2f} GiB" if amount is not None else "onbekend"
            def count(key):
                return memory[key] if memory[key] is not None else "?"
            lines.extend(["", "WERKGEHEUGEN",
                          f"Bezette sleuven volgens firmware  {count('populated')}/{count('slots')}",
                          "Som van de modules  " + gib(memory["module_bytes"]),
                          "Geheugen bij opstarten  " + gib(memory["boot_bytes"]),
                          "Bruikbaar in Linux  " + gib(memory["usable_bytes"]),
                          "Zie werkgeheugen.json voor de beschikbare modulegegevens.", *memory["warnings"]])
        state = progress["write_state"]
        outside = progress["witness"]
        lines.extend(["", "BEWAKING BIJ EXPORT",
                      "Laatste volledige meting  " + stamp(progress["measured_ts"]),
                      "Laatste bevestigde opslag  " + stamp(progress["committed_at"]),
                      "Bijbehorende meting  " + stamp(progress["committed_sample_ts"]),
                      "Schrijfstatus  " + watch.LABELS.get(state,"Bevestigd" if state=="ok" else "Nog geen bevestiging"),
                      f"Mislukte of overgeslagen opslagrondes sinds appstart  {progress['failed_writes']}",
                      f"Niet opgeslagen secundemetingen buiten de geheugenbuffer  {progress['dropped']}",
                      "Tweede apparaat  " + outside["state"] + " · laatste contact " + stamp(outside["last"]),
                      "Zie bewaking.json, seconden.jsonl en buitenmonitor.csv voor de waarnemingen.",
                      "De laatste seconden in het geheugen kunnen bij een harde stop verloren gaan."])
        for worker,values in progress["workers"].items():
            if values["state"] == "late":
                lines.append(f"{watch.WORKERS[worker]} liep {values['age_s']} seconden achter.")
    lines.extend(["", "SMART BIJ EXPORT", "Zie smart.json voor de uitleesmethoden en controles van de laatste 24 uur."])
    for row in health.get("smart_drives") or [health.get("smart", {})]:
        lines.append(smart_text(row))
    if health.get("smart_omitted"):
        lines.append(f"{health['smart_omitted']} schijven vallen buiten het maximum van {smart.MAX_DRIVES}.")
    lines.extend(["", "VERLOOP PER SCHIJF",
                  "Zie smart-trends.json en smart-metingen.csv. Een leeg meetveld betekent onbekend.",
                  "Een stijging valt tussen twee metingen. Het tijdstip en de oorzaak zijn onbekend."])
    if not series["drives"]:
        lines.append("Nog geen bruikbare SMART-metingen in deze periode.")
    for drive in series["drives"]:
        last = drive["points"][-1]
        scope = "schijf" if drive["scope"] == "disk" else "alleen deze aansluiting en opstartsessie"
        lines.append(f"{drive['device']} · {scope} · {len(drive['points'])} meting(en) · "
                     f"laatste op {analysis.local(last['measured_ts'])}")
        for key, base in drive["baseline"].items():
            value = last["values"].get(key)
            delta = drive["delta"].get(key)
            if value is None:
                status = "laatste waarde onbekend"
            elif delta and delta["reset"]:
                status = f"lagere waarde {value}, nieuwe beginstand"
            elif delta:
                status = f"nu {value} (+{value - base['value']} sinds beginstand)"
            else:
                status = "eerste waarde"
            lines.append(f"  {trends.COUNTERS[key]} · beginstand {base['value']} "
                         f"op {analysis.local(base['measured_ts'])} · {status}")
    for item in result["incidents"]:
        position = next((s["offset"] for s in snapshots["sessions"]
                         if s["boot"] and s["boot"] == logbook.boot_id(item["boot_before"])), None)
        lines.extend(["", item["label"], "Laatste meting  " + item["last_local"],
                      "Eerste meting   " + item["first_local"],
                      "Tussen metingen " + analysis.duration(item["gap_s"]),
                      "Herstart rond   " + (item["boot_local"] or "niet vast te stellen"),
                      f"Vooraf: {item['count']} metingen vanaf {analysis.local(item['window_start'])}"])
        if position is not None:
            lines.append(f"Logmap vooraf   logs/sessie-{-position}/ (indien beschikbaar)")
        if item.get("fast"):
            fast = item["fast"]
            lines.append(f"Secundemetingen rond de onderbreking  {fast['count']} · laatste {analysis.local(fast['last_ts'])}")
            if fast["max_stalled_s"] is not None:
                lines.append(f"Langste reeks met openstaande I/O zonder voltooiing  {fast['max_stalled_s']} s")
            if fast["workers"]:
                lines.append("Vertraagde onderdelen  " + ", ".join(watch.WORKERS.get(k,k) for k in fast["workers"]))
        else:
            lines.append("Geen secundemetingen rond deze onderbreking.")
        for task in item.get("blocked_processes",[]):
            lines.append(f"Wachtstand D · {logbook.clean_line(task['name'])} · {'TID' if task.get('thread') else 'PID'} {task['pid']} · "
                         f"waargenomen over {task['observed_s']} s · {task.get('wait') or 'wachtpunt onbekend'}")
        outside = item.get("witness")
        if outside:
            lines.append(f"Tweede apparaat · {outside['count']} controles van {analysis.local(outside['first'])} "
                         f"tot {analysis.local(outside['last'])}")
            for label,info in outside["observations"].items():
                lines.append(f"  {label} · {info['count']}× · eerste {analysis.local(info['first'])} · laatste {analysis.local(info['last'])}")
        else:
            lines.append("Geen onafhankelijke controle beschikbaar voor dit meetgat.")
        for row in item["smart_before"]:
            lines.append("SMART vóór onderbreking · " + smart_text(row, historical=True))
        lines.extend("SMART-vergelijking · " + note for note in item["smart_notes"])
        for pair in item["smart_comparisons"]:
            if pair["before"] and pair["after"]:
                lines.append(f"  {pair['after']['device']} · {analysis.local(pair['before']['measured_ts'])}"
                             f" → {analysis.local(pair['after']['measured_ts'])}")
        for field, name, unit in (("ram_pct", "RAM", "%"), ("cpu_pct", "CPU", "%"),
                                  ("temperature_c", "Temperatuur", " °C"), ("memory_psi_avg10", "Geheugendruk", "%"),
                                  ("iowait_pct", "I/O-wachttijd", "%"), ("disk_busy_pct", "Schijfbelasting", "%"),
                                  ("ffmpeg_rss_mib", "FFmpeg", " MiB")):
            metric = item["metrics"].get(field)
            if metric:
                lines.append(f"{name}: laatste {str(metric['last']) + unit if metric['last'] is not None else 'onbekend'}, "
                             f"gemiddeld {metric['mean']}{unit}, hoogste {metric['max']}{unit}")
            else:
                lines.append(name + ": geen gegevens")
        lines.extend(item["observations"] or ["Geen aanwijzing binnen de gecontroleerde grenzen."])
        lines.append("Oorzaak onbekend. Controleer ook de logs rond de laatste meting.")
    lines.extend(["", "LOGBOEKEN", "De bestanden bevatten het bewaarde einde van de logs per opstartsessie.",
                  "Bij stroomverlies kunnen de laatste regels ontbreken. Controleer de bestanden voor delen."])
    if snapshots["issue"]:
        lines.append(snapshots["issue"])
    for session in snapshots["sessions"]:
        sources = []
        for source, info in session["sources"].items():
            value = f"{source}: {info['state']}"
            if info.get("lines"):
                value += f" ({info['lines']} regels" + (", begrensd" if info["clipped"] else "") + ")"
            sources.append(value)
        lines.append(f"Sessie {session['offset']}  " + " | ".join(sources))
    lines.extend(["", "EXPORT", "Zie manifest.json voor bronnen, bewaarlimieten en ontbrekende rapporten.",
                  "processen-netwerk.jsonl bevat een momentopname per 5 minuten en de laatste meting voor elk onderzocht meetgat van de dag.",
                  *issues])
    return "\n".join(lines) + "\n"


def add_trends(archive, series):
    archive.writestr("smart-trends.json", encode(series))
    # Only numeric measurements, fixed labels, validated block names and local aliases.
    with archive.open("smart-metingen.csv", "w") as stream:
        with io.TextIOWrapper(stream, encoding="utf-8-sig", newline="") as text:
            writer = csv.writer(text, delimiter=";")
            writer.writerow(["Schijfcode", "Apparaat", "Meettijd", "Controletijd", *trends.METRICS.values()])
            for drive in series["drives"]:
                for point in drive["points"]:
                    writer.writerow([drive["drive_id"], point["device"], analysis.local(point["measured_ts"]),
                                     analysis.local(point["ts"]), *(point["values"].get(k) for k in trends.METRICS)])


def add_timeline(archive, store, since, now, incidents):
    """Five-minute snapshots plus the final observation before each gap. Stream one sample at a time."""
    fields = ("ts", "boot_id", "host_pid_visible", "process_count", "unread_processes",
              "top", "top_cpu", "ffmpeg", "containers", "resources", "connectivity",
              "storage_health", "disks", "oom_kill", "blocked_processes")
    with store.connect() as db:
        ids = set(db.execute("SELECT max(id) FROM samples WHERE ts BETWEEN ? AND ? GROUP BY ts/300",
                             (since, now)).fetchall())
        for gap in incidents:
            if gap["last_ts"] >= since:
                ids.update(db.execute("SELECT id FROM samples WHERE ts=? ORDER BY id DESC LIMIT 1", (gap["last_ts"],)))
        with archive.open("processen-netwerk.jsonl", "w") as stream:
            for ident in sorted(ids):
                row = db.execute("SELECT payload FROM samples WHERE id=?", ident).fetchone()
                if row:
                    sample = json.loads(row[0])
                    stream.write(encode({k: sample[k] for k in fields if k in sample}) + b"\n")


def event_index(store, now):
    with store.connect() as db:
        rows = db.execute("SELECT id,ts,kind,detail FROM events WHERE ts<=? ORDER BY ts DESC,id DESC LIMIT 1000", (now,))
        return [dict(zip(("id", "ts", "kind", "detail"), row)) for row in rows]


def add_reports(archive, store, events, now):
    """Prioritize restarts. Never inflate many detailed process snapshots at once."""
    primary = {"host_reboot", "monitor_interrupted"}
    restarts = [e for e in events if e["kind"] in primary]
    others = [e for e in events if e["kind"] not in primary and e["ts"] >= now - analysis.DAY]
    others.sort(key=lambda e: e["kind"]=="usb_connect")
    ordered = restarts[:6] + [e for e in restarts[6:] if e["ts"] >= now - analysis.DAY] + others
    omitted = []
    remaining = REPORT_BUDGET
    deadline = time.monotonic() + 22
    for event in ordered:
        ident = event["id"]
        if remaining <= 0 or time.monotonic() >= deadline:
            omitted.append(ident)
            continue
        try:
            with store.connect() as db:
                row = db.execute("SELECT report FROM events WHERE id=? AND length(report)<=?", (ident, REPORT_LIMIT)).fetchone()
            if not row:
                omitted.append(ident)
                continue
            raw = logbook.unpack(row[0], min(REPORT_LIMIT, remaining))
            payload = encode(json.loads(raw))
            remaining -= len(raw.encode())
            archive.writestr(f"rapporten/crashrapport-{ident}.json", payload)
        except (ValueError, EOFError, OSError, zlib.error, RecursionError):
            omitted.append(ident)
    return omitted


def add_logs(archive, book, snapshots, issues):
    for session in snapshots["sessions"]:
        key, index = session["boot"], -session["offset"]
        if not key:
            continue
        for source, info in session["sources"].items():
            if not info.get("lines"):
                continue
            try:
                payload = book.read(key, source)
            except (ValueError, OSError, EOFError, zlib.error):
                payload = None
            if payload:
                path = f"logs/sessie-{index}/{source}.log"
                archive.writestr(path, payload + "\n")
                info["file"] = path
            else:
                info["state"] = "onleesbaar"
                issues.append(f"Sessie {session['offset']} / {source} kon niet worden gelezen.")


def add_monitoring(archive, m, current, now, outside, issues):
    progress = current["watch"]
    archive.writestr("bewaking.json", encode(progress))
    count = 0
    with archive.open("seconden.jsonl","w") as stream:
        with m.store.connect() as db:
            for row in watch.history(db,now-min(7,m.days)*analysis.DAY,now):
                if row.get("issue") and "Een reeks secundemetingen is onleesbaar." not in issues:
                    issues.append("Een reeks secundemetingen is onleesbaar.")
                stream.write(encode(row)+b"\n")
                count += 1
    # The in-memory tail can overlap batches. Never silently present it as durable data.
    archive.writestr("geheugenbuffer.json",encode(m.watch.recent()))
    with archive.open("buitenmonitor.csv","w") as stream:
        with io.TextIOWrapper(stream, encoding="utf-8-sig", newline="") as out:
            writer = csv.writer(out,delimiter=";")
            writer.writerow([*witness.FIELDS,"observatie"])
            for row in outside:
                writer.writerow([*row,witness.describe(row)])
    archive.writestr("buitenmonitor.txt", (
        "Tijden zijn Unix-seconden. Het tweede apparaat controleert elke 5 seconden.\n"
        "router en host zijn pings. 1 betekent antwoord. observer, core en public zijn HTTP-statuscodes.\n"
        "-1 betekent fout, -2 time-out. Leeg betekent onbekend of niet ingesteld.\n"
        "received is het laatste contact op de tweede computer, sample de meettijd en commit de laatste bevestigde opslag.\n"
        "write_ok is 1 bij bevestigde opslag en 0 bij problemen. Controleer altijd de ouderdom van received.\n"
        "fast is de laatste secundemeting. blocked en stalled_s tonen pieken over de laatste vijf punten.\n"
        "kernel telt punten met een recente melding. late telt vertraagde onderdelen. ram_kib is beschikbaar geheugen.\n"
        "Een mislukte ping of een ontbrekend signaal bewijst geen vastloper. Controleer ook de klokken.\n"
    ))
    if progress["witness"]["syncing"]:
        issues.append("De buitenmonitor is nog aan het synchroniseren. Een deel van de historie ontbreekt.")
    if progress["witness"]["state"] not in ("disabled","linked"):
        issues.append("Geen actuele onafhankelijke meting. Controleer de buitenmonitor.")
    return count


class Reports:
    def __init__(self, monitor):
        self.monitor = monitor
        self.lock = threading.Lock()
        self.analysis_lock = threading.Lock()
        self.previous = None
        self.last = None

    def analyze(self, now, fresh=False, outside=None):
        with self.analysis_lock:
            if fresh or not self.previous or not 0 <= now - self.previous["ts"] < 60:
                m = self.monitor
                self.previous = analysis.analyze(m.store, now, m.interval, m.days, m.options,
                                                 m.witness.history(now) if outside is None else outside)
            return self.previous

    def status(self):
        return {"analysis": self.analyze(int(time.time())), "logs": self.monitor.book.snapshot(),
                "exporting": self.lock.locked(), "last_export": self.last}

    def build(self, now):
        m = self.monitor
        outside = m.witness.history(now)
        result = self.analyze(now, fresh=True, outside=outside)
        snapshots = m.book.snapshot()
        current = m.status()
        health = current["storage_health"]
        events = event_index(m.store, now)
        timestamp = datetime.fromtimestamp(now, analysis.ZONE)
        filename = timestamp.strftime("HA-Crash-Diagnose-%Y-%m-%d-%H%M.zip")
        issues = []
        since = now - analysis.DAY
        buf = io.BytesIO()
        with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=3) as archive:
            archive.writestr("analyse.json", encode(result))
            db = current["database"]
            archive.writestr("database.json", encode(db))
            archive.writestr("werkgeheugen.json", encode(current["memory"]))
            if db["state"] == "paused":
                issues.append("Databaseopslag gepauzeerd. Er zijn geen nieuwe metingen opgeslagen.")
            if db.get("recovery"):
                issues.append("Na databaseherstel kan historie ontbreken. Een meetgat kan hierdoor zijn ontstaan.")
            if db["check"] == "incomplete":
                issues.append("De laatste databasecontrole kon niet worden afgerond.")
            fast_count = add_monitoring(archive,m,current,now,outside,issues)
            archive.writestr("systeem.json", encode(current))
            archive.writestr("gebeurtenissen.json", encode(events))
            archive.writestr("usb-opslag.json", encode({"hardware": current["storage_health"],
                                                       **m.store.storage_events()}))
            try:
                history = m.store.smart_history(since, now)
            except (ValueError, RecursionError):
                history = []
                issues.append("De SMART-historie kon niet volledig worden gelezen.")
            archive.writestr("smart.json", encode({
                "ts": now, "mode": health["smart_mode"], "interval_s": smart.INTERVAL,
                "primary": health["smart"], "drives": health["smart_drives"],
                "omitted": health["smart_omitted"], "history_since": since, "history": history,
                "note": "ts is het tijdstip van de controle. measured_ts is de meettijd van de bron. "
                        "Ontbrekende gegevens en een niet-bereikbare schijf geven geen gezondheidsoordeel.",
            }))
            series = trends.history(m.store, now, min(m.days, 7) * 24)
            add_trends(archive, series)
            archive.writestr("metingen-24h.csv", m.store.csv_export(since, now))
            archive.writestr("grafiek-24h.json", encode(m.store.graph(since, now)))
            add_timeline(archive, m.store, since, now, result["incidents"])
            add_logs(archive, m.book, snapshots, issues)
            missing = add_reports(archive, m.store, events, now)
            if missing:
                issues.append(f"{len(missing)} detailrapport(en) ontbreken door grootte, tijd of een leesfout.")
            if not current["sample"]:
                issues.append("Nog geen opgeslagen metingen.")
            if not current["journal_ok"]:
                issues.append("Kernelcontrole via het lokale journal nog niet bevestigd.")
            archive.writestr("SAMENVATTING.txt", summary(result, snapshots, issues, health, series,
                                                        current["watch"], current["memory"]))
            archive.writestr("manifest.json", encode({
                "fast_records": fast_count, "witness_records": len(outside),
                "version": VERSION, "ts": now, "local": analysis.local(now),
                "logs": snapshots, "lines_per_source": logbook.TAIL_LINES,
                "smart_records": len(history), "smart_omitted": health["smart_omitted"],
                "smart_trends_since": series["from"], "smart_drives": len(series["drives"]),
                "smart_points": sum(len(d["points"]) for d in series["drives"]),
                "bytes_per_source": logbook.TAIL_BYTES, "metrics_since": since,
                "events": len(events), "report_scope": "Laatste zes herstarts/onderbrekingen en gebeurtenissen van 24 uur",
                "omitted_reports": missing, "notes": issues, "files": archive.namelist(),
            }))
        self.last = {"ts": now, "bytes": buf.tell(), "omitted_reports": len(missing)}
        return filename, buf.getvalue()
