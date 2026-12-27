"""Read-only, boot-specific memory inventory. Never infer DIMM sizes from MemTotal."""
from pathlib import Path
import re
import subprocess

import logbook

UDEV = Path("/run/udev/data/+dmi:id")
SLOTS = re.compile(r"DMI:\s*Memory slots populated:\s*(\d{1,3})/(\d{1,3})\b", re.I)
BOOT = re.compile(r"\bMemory:\s*\d{1,14}K/(\d{1,14})K available\b", re.I)
PROPERTY = re.compile(r"(?:E:\s*)?MEMORY_DEVICE_(\d{1,3})_(LOCATOR|BANK_LOCATOR|PRESENT|SIZE|TYPE|"
                      r"MANUFACTURER|PART_NUMBER|SPEED_MTS|CONFIGURED_SPEED_MTS)=(.{1,100})")
MAX_SLOTS = 128


def number(text, limit):
    if text and re.fullmatch(r"[0-9]{1,16}", text) and 0 < int(text) <= limit:
        return int(text)
    return None


def label(value):
    if not value or value.strip().lower() in ("unknown", "none", "not specified", "no module installed"):
        return None
    return logbook.clean_line(value.strip())[:64]


def read_inventory(text):
    """Whitelist module properties. Firmware serial numbers, UUIDs and asset tags stay out."""
    devices = {}
    count = None
    for line in text.splitlines():
        match = re.fullmatch(r"(?:E:\s*)?MEMORY_ARRAY_NUM_DEVICES=(\d{1,3})", line)
        if match:
            count = number(match[1], MAX_SLOTS)
        match = PROPERTY.fullmatch(line)
        if match and int(match[1]) < MAX_SLOTS:
            devices.setdefault(int(match[1]), {})[match[2]] = match[3]
    rows = []
    for index, info in sorted(devices.items()):
        size = number(info.get("SIZE"), 2**50)
        # systemd can omit SIZE for an unknown capacity, absence is not a zero.
        present = True if size or info.get("PRESENT") == "1" else (
            False if info.get("PRESENT") == "0" else None)
        rows.append(dict(index=index, locator=label(info.get("LOCATOR")) or label(info.get("BANK_LOCATOR")),
                         present=present, size_bytes=size, type=label(info.get("TYPE")),
                         manufacturer=label(info.get("MANUFACTURER")), part=label(info.get("PART_NUMBER")),
                         configured_mts=number(info.get("CONFIGURED_SPEED_MTS"), 100000),
                         rated_mts=number(info.get("SPEED_MTS"), 100000)))
    return count, rows


def inventory(text, kernel, usable):
    count, modules = read_inventory(text)
    slots, boot = SLOTS.search(kernel), BOOT.search(kernel)
    populated = None
    conflicts = False
    if slots and 0 <= int(slots[1]) <= int(slots[2]) <= MAX_SLOTS and int(slots[2]):
        populated, total = int(slots[1]), int(slots[2])
        conflicts = count is not None and count != total
        count = total
    complete = bool(count and [m["index"] for m in modules] == list(range(count)))
    if complete and all(m["present"] is not None for m in modules):
        occupied = sum(m["present"] for m in modules)
        if populated is None:
            populated = occupied
        elif populated != occupied:
            conflicts = True
    installed = None
    if complete and not conflicts and all(m["size_bytes"] or m["present"] is False for m in modules):
        installed = sum(m["size_bytes"] or 0 for m in modules)
    boot_bytes = int(boot[1]) * 1024 if boot else None
    warnings = []
    if conflicts:
        warnings.append("Het opstartlog en de modulegegevens spreken elkaar tegen.")
    if installed and usable and installed - usable > max(1024**3, installed // 5):
        warnings.append("Linux kan aanzienlijk minder RAM gebruiken dan de firmware per module meldt. "
                        "Controleer de capaciteit in het BIOS en test de modules afzonderlijk.")
    return dict(slots=count, populated=populated, modules=modules, module_bytes=installed,
                usable_bytes=usable, boot_bytes=boot_bytes, warnings=warnings,
                sources=[name for name, found in (("udev", modules), ("kernel", slots or boot)) if found])


def describe(data):
    """Single-line summaries for ha apps logs, including hosts without DMI properties."""
    def amount(value):
        return "onbekend" if value is None else f"{value / 2**30:.2f} GiB"

    occupied = data["populated"] if data["populated"] is not None else "?"
    yield (f"{occupied}/{data['slots'] or '?'} sleuven bezet · Linux bruikbaar {amount(data['usable_bytes'])}"
           f" · Bij opstarten {amount(data['boot_bytes'])}")
    if not data["modules"]:
        yield "Geen gegevens per module beschikbaar."
    for module in data["modules"]:
        title = module["locator"] or f"Sleuf {module['index']+1}"
        if module["present"] is False:
            yield title + " · leeg"
        else:
            fields = (title, amount(module["size_bytes"]), module["type"], module["manufacturer"], module["part"])
            yield " · ".join(field for field in fields if field)
    yield from data["warnings"]


def collect(key, usable, path=UDEV):
    text = ""
    try:
        with path.open("rb") as stream:
            raw = stream.read(256 * 1024 + 1)
        if len(raw) <= 256 * 1024:
            text = raw.decode("utf-8", "replace")
    except OSError:
        pass
    lines = ""
    boot = logbook.boot_id(key)
    if boot:
        for directory in logbook.journal_dirs():
            try:
                lines += "\n" + logbook.journal_read(directory, [
                    "--boot=" + boot, "--output=cat", "--lines=8", "_TRANSPORT=kernel",
                    "--grep=Memory slots populated:|Memory: [0-9]+K/"], 16384)
            except (OSError, ValueError, subprocess.SubprocessError):
                continue
        if not SLOTS.search(lines) or not BOOT.search(lines):
            try:
                lines += "\n" + logbook.retrieve(boot, "kernel", 10000)[0]
            except (OSError, RuntimeError, ValueError, subprocess.SubprocessError):
                pass
    return inventory(text, lines, usable)
