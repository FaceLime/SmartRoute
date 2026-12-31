"""Bounded, read-only Windows installed application inventory.

Registry entries are untrusted hints, not commands. No uninstall command is
read/executed, no directory recursion or network access is performed. Only an
explicit, existing local executable can yield an exact PROCESS-PATH target.
The inventory and its change tracking are local metadata, never a rule change.
"""
from __future__ import annotations

import hashlib
import ntpath
import os
import re
import stat
import time
import unicodedata

MAX_APPS = 2048
MAX_RECORDS = 4096
MAX_KNOWN = 8192
MAX_LABEL = 140
MAX_PATH = 512                  # routing.validate_rule's own hard limit
_ID = re.compile(r"app-[0-9a-f]{24}\Z")
_DRIVE_PATH = re.compile(r"[A-Za-z]:\\.+\Z")
_ENV = re.compile(r"%([^%]{1,80})%")
_DEVICE = re.compile(r"(?:CON|PRN|AUX|NUL|COM[1-9¹²³]|LPT[1-9¹²³])(?:\.|$)", re.I)
_INSTALLER = re.compile(
    r"(?:unins(?:t(?:all(?:er)?)?)?[0-9_-]*|uninstall(?:er)?|install(?:er)?|setup"
    r"|maintenancetool|repair|updat(?:e|er))(?:[_.-]?(?:x86|x64|arm64|win64|win32|[0-9]+))*\Z",
    re.I,
)
# Windows generic executables can host unrelated processes. An installed-app
# choice must not silently create an exception for an entire host/installer.
_GENERIC_HOST = {
    "msiexec", "rundll32", "regsvr32", "cmd", "powershell", "pwsh",
    "wscript", "cscript", "mshta", "dllhost", "svchost", "conhost", "explorer",
}
_SOURCES = ("uninstall", "app_path")


def _label(value):
    if not isinstance(value, str):
        return ""
    value = value[:MAX_LABEL * 3]
    # No control characters, bidi overrides, surrogate code-points, markup or
    # ambiguous newlines. The GUI should still HTML-escape all registry labels.
    value = "".join(
        ch if not unicodedata.category(ch).startswith("C") and ch not in "<>" else " "
        for ch in value
    )
    return " ".join(value.split())[:MAX_LABEL].strip()


def _id(kind, value):
    return "app-" + hashlib.sha256((kind + "\x1f" + value).encode("utf-8", "surrogatepass")).hexdigest()[:24]


def _valid_id(value):
    return isinstance(value, str) and _ID.fullmatch(value) is not None


def _expand_env(value, environ):
    if "%" not in value:
        return value
    names = {key.casefold(): val for key, val in environ.items() if isinstance(key, str) and isinstance(val, str)}
    def sub(match):
        return names.get(match.group(1).casefold(), match.group(0))
    value = _ENV.sub(sub, value)
    # No nested expansion, command expansion, or unresolved variable.
    return None if "%" in value else value


def _path_parts(value):
    if not isinstance(value, str) or not 1 <= len(value) <= MAX_PATH:
        return None
    if any(unicodedata.category(ch).startswith("C") for ch in value):
        return None
    value = value.replace("/", "\\")
    if not _DRIVE_PATH.fullmatch(value):
        # UNC, drive-relative, extended/device paths and relative paths denied.
        return None
    drive, tail = ntpath.splitdrive(value)
    parts = tail[1:].split("\\")
    if any(
        not part or part in (".", "..") or part != part.strip() or part.endswith(".")
        or _DEVICE.match(part) or re.search(r"~[0-9]+(?:\.|$)",part)
        or any(ch in part for ch in ',:"<>|?*%')
        for part in parts
    ):
        return None
    return drive.upper() + "\\" + "\\".join(parts)


def _looks_like_installer(path):
    stem = ntpath.splitext(ntpath.basename(path))[0].casefold()
    if _INSTALLER.fullmatch(stem) or stem in _GENERIC_HOST:
        return True
    # Explicitly named uninstall/setup helpers shipped next to a product.
    return bool(re.search(r"(?:^|[-_. ])(?:uninstall(?:er)?|unins[0-9]+|setup|installer)(?:[-_. ]|$)", stem))


def _system_path(path, environ=None):
    # System paths do not identify installed desktop applications. A generic
    # executable might service many unrelated apps. Account for a relocated
    # Windows root as provided by the local OS; fallback covers fake fixtures.
    drive, tail = ntpath.splitdrive(path)
    if tail.split("\\")[1].casefold() in ("windows", "winnt"):
        return True
    values = os.environ if environ is None else environ
    for key, value in values.items():
        if key.casefold() not in ("systemroot", "windir") or not isinstance(value, str):
            continue
        root = _path_parts(value.rstrip("\\/"))
        if not root:
            continue
        try:
            if ntpath.commonpath([path.casefold(), root.casefold()]) == root.casefold():
                return True
        except ValueError:
            continue
    return False


def _local_regular_exe(path):
    """Only fixed local drives, no reparse/alias chain and no traversal.

    Checking each ancestor before the next avoids probing across a junction or
    symlink to a remote location. DRIVE_FIXED does not prove a filesystem cannot
    change later; the caller should revalidate just before making a rule.
    """
    if os.name != "nt":
        return False
    try:
        import ctypes
        root = ntpath.splitdrive(path)[0] + "\\"
        if ctypes.windll.kernel32.GetDriveTypeW(ctypes.c_wchar_p(root)) != 3:  # DRIVE_FIXED
            return False
        info = os.lstat(root)
        if getattr(info, "st_file_attributes", 0) & 0x400 or stat.S_ISLNK(info.st_mode):
            return False
        parts = path[len(root):].split("\\")
        current = root
        for i, part in enumerate(parts):
            current = ntpath.join(current, part)
            info = os.lstat(current)
            if getattr(info, "st_file_attributes", 0) & 0x400 or stat.S_ISLNK(info.st_mode):
                return False
            if i + 1 == len(parts):
                return stat.S_ISREG(info.st_mode) and getattr(info,"st_nlink",1) == 1
            if not stat.S_ISDIR(info.st_mode):
                return False
    except (OSError, ValueError, AttributeError, ImportError):
        pass
    return False


def _resolve_path(value, *, exists=None, icon=False, environ=None):
    """Parse registry data as an exact executable filename, never an argv."""
    if not isinstance(value, str) or not value.strip() or len(value) > 2 * MAX_PATH:
        return None, "no_executable"
    value = value.strip()
    if icon:
        # DisplayIcon may contain a resource index; remove only a final numeric
        # index and allow a matching quotation pair around the pathname.
        match = re.fullmatch(r'"([^"]+)"(?:\s*,\s*[+-]?\d{1,10})?', value)
        if match:
            value = match.group(1)
        elif '"' not in value:
            value = re.sub(r"\s*,\s*[+-]?\d{1,10}\s*$", "", value)
        else:
            return None, "unsafe_executable"
    elif value.startswith('"') and value.endswith('"') and value.count('"') == 2:
        value = value[1:-1]
    value = _expand_env(value, os.environ if environ is None else environ)
    path = _path_parts(value)
    if not path or ntpath.splitext(path)[1].casefold() != ".exe":
        return None, "unsafe_executable"
    if _looks_like_installer(path) or _system_path(path, environ):
        return None, "installer_or_host"
    try:
        if not (exists or _local_regular_exe)(path):
            return None, "missing_executable"
    except (OSError, ValueError):
        return None, "missing_executable"
    return path, None


def safe_executable_path(value, *, exists=None):
    """Revalidate an exact canonical local exe immediately before rule creation.

    This public validator deliberately does not interpret resource indexes.
    Input is the inventory's returned path, never a user-supplied command.
    """
    if not isinstance(value, str) or value != _path_parts(value):
        return None
    return _resolve_path(value, exists=exists)[0]


def _record_key(record, source):
    key = record.get("key")
    hive = record.get("hive")
    if (
        not isinstance(key, str) or not key or len(key) > 512
        or any(unicodedata.category(ch).startswith("C") for ch in key)
        or hive not in ("HKLM", "HKCU")
    ):
        return None
    # Registry views can reflect the same app; hive stays part of identity.
    return source + "|" + hive + "|" + key.casefold()


def discover_apps(records, *, exists=None, environ=None, stop=None):
    """Pure normalization of registry observations, optionally test-injected.

    Accepted record keys: source, hive, key, name, executable. For uninstall
    source executable is DisplayIcon (resource-index syntax allowed); for
    app_path it is the exact default value. UninstallString and all unrelated
    fields are intentionally ignored.
    """
    per_entry = {}
    for index, record in enumerate(records):
        if index >= MAX_RECORDS or (stop is not None and stop()):
            break
        if not isinstance(record, dict):
            continue
        source = record.get("source")
        if source not in _SOURCES or record.get("hidden") is True:
            continue
        key = _record_key(record, source)
        if key is None:
            continue
        name = _label(record.get("name"))
        if source == "app_path":
            app_key = record["key"]
            if ntpath.basename(app_key) != app_key or ntpath.splitext(app_key)[1].casefold() != ".exe":
                continue
            name = name or _label(ntpath.splitext(app_key)[0])
        if not name:
            continue
        path, reason = _resolve_path(record.get("executable"), exists=exists, icon=source == "uninstall", environ=environ)
        row = {
            "id": _id("path", path.casefold()) if path else _id("registry", key),
            "name": name, "path": path, "source": source, "reason": reason,
        }
        # Prefer a resolved observation of a reflected key. If two variants
        # of the same key have distinct executable paths, keep both separately.
        entry = (key, path.casefold() if path else "")
        prior = per_entry.get(entry)
        if prior is None or (row["name"].casefold(), row["name"]) < (prior["name"].casefold(), prior["name"]):
            per_entry[entry] = row
    resolved_keys = {key for (key, path) in per_entry if path}
    by_id = {}
    for (key, path), row in per_entry.items():
        if not path and key in resolved_keys:
            continue
        previous = by_id.get(row["id"])
        # Prefer human-readable DisplayName over executable stem when an
        # uninstall entry and App Paths resolve to the same exact executable.
        order = (row["source"] != "uninstall", row["name"].casefold(), row["name"], row["path"] or "")
        prior_order = (
            previous["source"] != "uninstall", previous["name"].casefold(), previous["name"], previous["path"] or ""
        ) if previous else None
        if previous is None or order < prior_order:
            by_id[row["id"]] = row
    return sorted(by_id.values(), key=lambda a: (a["name"].casefold(), a["name"], a["id"]))[:MAX_APPS]


def _registry_observations(winreg, *, seconds=5.0, cancel=None):
    root_key = "Software\\Microsoft\\Windows\\CurrentVersion"
    specs = (("uninstall", root_key + "\\Uninstall"), ("app_path", root_key + "\\App Paths"))
    views = [getattr(winreg, "KEY_WOW64_64KEY", 0), getattr(winreg, "KEY_WOW64_32KEY", 0)]
    views = list(dict.fromkeys(views))
    hives = (("HKCU", winreg.HKEY_CURRENT_USER), ("HKLM", winreg.HKEY_LOCAL_MACHINE))
    records = []
    status = "ok"
    opened = 0
    total = 0
    deadline = time.monotonic() + max(0.1, min(10.0, float(seconds)))

    def cancelled():
        return cancel is not None and cancel.is_set()

    def missing(exc):
        return isinstance(exc, FileNotFoundError) or getattr(exc, "winerror", None) in (2, 3, 87)
    def end(exc):
        return getattr(exc, "winerror", None) == 259
    def value(key, name):
        try:
            val, kind = winreg.QueryValueEx(key, name)
            return val if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ) and isinstance(val, str) else None
        except OSError:
            return None
    def hidden(key):
        try:
            val, kind = winreg.QueryValueEx(key, "SystemComponent")
            return kind == winreg.REG_DWORD and val == 1
        except OSError:
            return False

    for hive_name, hive in hives:
        for view in views:
            for source, branch in specs:
                if cancelled() or total >= MAX_RECORDS or time.monotonic() >= deadline:
                    return records, "partial"
                try:
                    root = winreg.OpenKey(hive, branch, 0, winreg.KEY_READ | view)
                except OSError as exc:
                    if not missing(exc):
                        status = "partial"
                    continue
                opened += 1
                with root:
                    i = 0
                    while not cancelled() and total < MAX_RECORDS and time.monotonic() < deadline:
                        try:
                            sub = winreg.EnumKey(root, i)
                        except OSError as exc:
                            if not end(exc):
                                status = "partial"
                            break
                        i += 1
                        total += 1
                        if not isinstance(sub, str) or not sub or len(sub) > 512 or "\\" in sub or "\x00" in sub:
                            continue
                        try:
                            entry = winreg.OpenKey(root, sub, 0, winreg.KEY_READ | view)
                        except OSError as exc:
                            if not missing(exc):
                                status = "partial"
                            continue
                        with entry:
                            if source == "uninstall":
                                row = {
                                    "source": source, "hive": hive_name, "key": sub,
                                    "name": value(entry, "DisplayName"), "executable": value(entry, "DisplayIcon"),
                                    "hidden": hidden(entry),
                                }
                            else:
                                row = {
                                    "source": source, "hive": hive_name, "key": sub,
                                    "executable": value(entry, None),
                                }
                            records.append(row)
                    else:
                        return records, "partial"
    return records, status if opened else "unavailable"


def scan_installed_apps(cancel=None):
    """Windows only, no elevated access, writes, registry commands or network."""
    if os.name != "nt":
        return {"supported": False, "status": "unavailable", "apps": []}
    try:
        import winreg
        observations, status = _registry_observations(winreg, cancel=cancel)
        # Bound the path validation pass separately. A fixed drive/file query
        # can still be slow; do not recurse, run subprocesses or scan disks.
        deadline = time.monotonic() + 6.0
        timed_out = False
        def stop():
            nonlocal timed_out
            timed_out = timed_out or (cancel is not None and cancel.is_set()) or time.monotonic() >= deadline
            return timed_out
        # Stop before processing an unexamined record. Do not falsely report
        # an unprobed pathname as missing merely because the scan timed out.
        apps = discover_apps(observations, exists=_local_regular_exe, stop=stop)
        if timed_out or len(apps) >= MAX_APPS:
            status = "partial"
        return {"supported": True, "status": status, "apps": apps}
    except (OSError, ValueError, ImportError):
        return {"supported": True, "status": "unavailable", "apps": []}


def _ordered_ids(values):
    if not isinstance(values, list):
        return []
    return list(dict.fromkeys(value for value in values[:MAX_KNOWN] if _valid_id(value)))


def merge_inventory(previous, scan):
    """First complete scan establishes the baseline; later detections persist.

    Store baseline, known and new_ids locally. The caller may remove an ID
    from new_ids after the user has made an explicit decision. A failed or
    partial scan cannot discard prior known IDs or establish a baseline.
    This function neither creates process rules nor changes active routing.
    """
    previous = previous if isinstance(previous, dict) else {}
    scan = scan if isinstance(scan, dict) else {}
    supported = scan.get("supported") is True
    status = scan.get("status")
    if status not in ("ok", "partial", "unavailable") or not supported:
        status = "unavailable"
    baseline = previous.get("baseline") is True
    known = _ordered_ids(previous.get("known"))
    new = _ordered_ids(previous.get("new_ids"))
    apps = []
    seen = set()
    raw_apps = scan.get("apps")
    if supported and status in ("ok", "partial") and isinstance(raw_apps, list):
        for a in raw_apps[:MAX_APPS]:
            if not isinstance(a, dict) or not _valid_id(a.get("id")) or a["id"] in seen:
                continue
            name = _label(a.get("name"))
            source = a.get("source")
            if not name or source not in _SOURCES:
                continue
            path = _path_parts(a.get("path"))
            if path is not None and (ntpath.splitext(path)[1].casefold() != ".exe" or _looks_like_installer(path) or _system_path(path)):
                path = None
            reason = a.get("reason")
            if path is not None and (reason is not None or _id("path", path.casefold()) != a["id"]):
                path = None
            row = {
                "id": a["id"], "name": name, "path": path,
                "source": source, "reason": None if path else (
                    reason if reason in ("no_executable", "unsafe_executable", "missing_executable", "installer_or_host") else "no_executable"
                ),
            }
            seen.add(row["id"])
            apps.append(row)
    if status in ("ok", "partial"):
        if baseline:
            known_set = set(known)
            # Partial scans can prove new exact executable paths but may see
            # only a transient/stale unresolved registry key. Defer those
            # additions until a complete observation.
            additions = [row["id"] for row in apps if row["id"] not in known_set
                         and (status == "ok" or row["path"] is not None)]
            known = list(dict.fromkeys(known + additions))[-MAX_KNOWN:]
            new = list(dict.fromkeys(new + additions))[-MAX_KNOWN:]
        elif status == "ok":
            known = [row["id"] for row in apps]
            new = []
            baseline = True
    new_set = set(new)
    for row in apps:
        row["new"] = row["id"] in new_set
    return {
        "supported": supported, "status": status, "baseline": baseline,
        "known": known, "new_ids": new, "apps": apps,
    }
