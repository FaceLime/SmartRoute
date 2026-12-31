"""Portable installation layout and one-time read-only legacy data migration."""
from __future__ import annotations

import contextlib
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import sqlite3
import tempfile

from engine import Vault, get_asset, atom
from updater import is_reparse

LAYOUT = {"schema": 1, "layout": "SmartRoute-portable"}
MARKER = ".portable-layout.json"
VERSION_DIR = re.compile(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)-[0-9a-f]{12}-[0-9a-f]{8}")


class PortableError(RuntimeError):
    """Fixed user-facing errors only."""


def legacy_root(environ=None):
    value = (os.environ if environ is None else environ).get("LOCALAPPDATA")
    return Path(value) / "SmartRoute" if value else None


def _under(path, parent):
    try:
        # Windows comparisons are case-insensitive; do not use input paths from JSON.
        a = os.path.normcase(str(Path(path).resolve()))
        b = os.path.normcase(str(Path(parent).resolve()))
        return os.path.commonpath([a,b]) == b
    except (OSError,ValueError):
        return False


def _valid_marker(data):
    marker=Path(data)/MARKER
    try:
        if is_reparse(marker) or marker.stat().st_size>1000:return False
        return json.loads(marker.read_text(encoding="utf-8"))==LAYOUT
    except (OSError,ValueError):
        return False


def validate_data_root(data):
    """Reject existing reparse points before any service/lock/database can write."""
    data=Path(data)
    if is_reparse(data):
        raise PortableError("Папка данных перенаправлена; запуск остановлен.")
    if not data.exists():return
    if not data.is_dir():raise PortableError("Путь data не является папкой.")
    def scan_failure(_):raise PortableError("Не удалось безопасно проверить папку data.")
    for root,dirs,files in os.walk(data,followlinks=False,onerror=scan_failure):
        for name in dirs+files:
            if is_reparse(Path(root)/name):
                raise PortableError("В папке data обнаружена ссылка или перенаправление. Запуск остановлен, данные не изменены.")


def resolve_data_root(entry, frozen=False, legacy=None):
    """Resolve solely from known executable/script path and strict on-disk layout."""
    entry=Path(os.path.abspath(entry));folder=entry.parent
    if legacy is not None and _under(entry,legacy):
        raise PortableError(
            "Эта сборка находится в старом каталоге LocalAppData. Скачай чистый Portable-Windows ZIP "
            "с https://github.com/FaceLime/SmartRoute/releases/latest, распакуй в выбранную папку SmartRoute "
            "и запусти SmartRoute.exe. Либо скопируй папку native целиком в выбранную папку. "
            "Старые данные не удалены и будут перенесены в data новой папки, если это безопасно."
        )
    if is_reparse(entry) or is_reparse(folder):
        raise PortableError("Папка приложения перенаправлена; распакуй SmartRoute в обычную папку.")
    # Native compatibility archive: the chosen installation is the outer source
    # folder, not native/. This preserves one data folder beside the launcher.
    if frozen and folder.name.casefold()=="native" and (folder.parent/"Start.cmd").is_file() and (folder.parent/"app.py").is_file():
        folder=folder.parent
    # Versioned update: derive the existing data folder from exact known nesting,
    # never from an arbitrary path in a manifest/pointer or environment variable.
    if folder.parent.name=="versions":
        data=folder.parent.parent
        base=data.parent
        if (data.name!="data" or not VERSION_DIR.fullmatch(folder.name) or
            any(is_reparse(p) for p in (data,folder.parent,folder,base)) or
            not _valid_marker(data) or
            not (((base/"SmartRoute.exe").is_file() and not is_reparse(base/"SmartRoute.exe")) or ((base/"desktop.py").is_file() and not is_reparse(base/"desktop.py")) or ((base/"native"/"SmartRoute.exe").is_file() and not is_reparse(base/"native") and not is_reparse(base/"native"/"SmartRoute.exe")))):
            raise PortableError("Некорректная структура папки обновления. Запусти SmartRoute из исходной portable-папки.")
        return data
    if is_reparse(folder) or is_reparse(folder/"data"):
        raise PortableError("Папка данных перенаправлена; выбери обычную доступную папку.")
    return folder/"data"


@contextlib.contextmanager
def _legacy_lock(root):
    """Only open an existing lock read-only; never create or change legacy files."""
    path=root/"instance.lock"
    if is_reparse(root) or is_reparse(path) or not path.is_file():
        raise PortableError("Старое приложение может быть запущено: не удалось проверить его блокировку. Закрой старый SmartRoute.")
    try:
        with path.open("rb") as f:
            if os.name=="nt":
                import msvcrt
                f.seek(0)
                msvcrt.locking(f.fileno(),msvcrt.LK_NBLCK,1)
            else:
                import fcntl
                fcntl.flock(f,fcntl.LOCK_EX|fcntl.LOCK_NB)
            yield
    except BlockingIOError:
        raise PortableError("Старый SmartRoute запущен. Закрой его и повтори запуск portable-версии; действующий VPN-клиент не трогай.") from None
    except OSError:
        raise PortableError("Не удалось безопасно проверить старую папку. Закрой старый SmartRoute и повтори запуск.") from None


def _safe_regular(path,max_size=200*1024*1024):
    return not is_reparse(path) and path.is_file() and path.stat().st_size<=max_size


def _valid_vault(path,dev):
    if not _safe_regular(path,20*1024*1024):return False
    try:
        s=Vault(path,dev).load()
        return (isinstance(s,dict) and isinstance(s.get("subs"),list) and
                isinstance(s.get("groups"),dict) and isinstance(s.get("settings"),dict) and isinstance(s.get("rules"),list))
    except Exception:return False


def _copy_history(legacy,destination):
    src=legacy/"history.sqlite3"
    if not _safe_regular(src) or (legacy/"history.sqlite3-wal").exists() or (legacy/"history.sqlite3-journal").exists():return False
    try:
        # Immutable read-only URI prevents SQLite from creating WAL/shm or
        # performing recovery/writes in the legacy directory.
        uri=src.resolve().as_uri()+"?mode=ro&immutable=1"
        with contextlib.closing(sqlite3.connect(uri,uri=True)) as old:
            if old.execute("PRAGMA quick_check").fetchone()!=("ok",):return False
            with contextlib.closing(sqlite3.connect(destination)) as new:old.backup(new)
        return True
    except Exception:
        destination.unlink(missing_ok=True)
        return False


def _copy_core(legacy,destination):
    try:
        name,digest=get_asset()
        src=legacy/"core"/name
        if is_reparse(legacy/"core") or not _safe_regular(src,60_000_000):return False
        blob=src.read_bytes()
        if hashlib.sha256(blob).hexdigest()!=digest:return False
        destination.mkdir()
        (destination/name).write_bytes(blob)
        return True
    except Exception:
        if destination.exists():shutil.rmtree(destination,ignore_errors=True)
        return False


def prepare_data_root(data,legacy=None,dev=False):
    """Called while caller owns new instance.lock. Copy verified files only into empty data."""
    data=Path(data)
    validate_data_root(data)
    data.mkdir(parents=True,exist_ok=True)
    marker=data/MARKER
    if is_reparse(marker) or (marker.exists() and not _valid_marker(data)):
        raise PortableError("Маркер portable-папки повреждён; данные не изменены.")
    # Existing app data is authoritative; never overwrite it.
    if any(p.name not in ("instance.lock",MARKER) for p in data.iterdir()):
        if not marker.exists():atom(marker,json.dumps(LAYOUT).encode())
        return {"status":"existing","copied":[],"skipped":[]}
    copied=[];skipped=[]
    if legacy is not None:
        legacy=Path(legacy)
        if _under(data,legacy) or _under(legacy,data):
            raise PortableError("Новая portable-папка не должна находиться внутри старой папки LocalAppData.")
        candidates=[legacy/"settings.dpapi",legacy/"history.sqlite3",legacy/"core"]
        if any(p.exists() for p in candidates):
            with _legacy_lock(legacy):
                with tempfile.TemporaryDirectory(prefix=".migration-",dir=data) as tmp:
                    temp=Path(tmp)
                    vault=legacy/"settings.dpapi"
                    if vault.exists():
                        if _valid_vault(vault,dev):shutil.copyfile(vault,temp/"settings.dpapi");copied.append("settings")
                        else:skipped.append("settings")
                    if (legacy/"history.sqlite3").exists():
                        if _copy_history(legacy,temp/"history.sqlite3"):copied.append("history")
                        else:skipped.append("history")
                    if (legacy/"core").exists():
                        if _copy_core(legacy,temp/"core"):copied.append("core")
                        else:skipped.append("core")
                    moved=[]
                    try:
                        for name in ("settings.dpapi","history.sqlite3","core"):
                            src=temp/name;dst=data/name
                            if not src.exists():continue
                            if dst.exists() or is_reparse(dst):raise PortableError("Найдены данные новой папки; перенос отменён.")
                            os.rename(src,dst);moved.append((src,dst))
                    except Exception:
                        for src,dst in reversed(moved):
                            try:os.rename(dst,src)
                            except OSError:pass
                        raise
    atom(marker,json.dumps(LAYOUT).encode())
    return {"status":"migrated" if copied else "new","copied":copied,"skipped":skipped}


def migration_message(report):
    if not report or (not report.get("copied") and not report.get("skipped")):return ""
    labels={"settings":"настройки и подписки","history":"история","core":"архив ядра"}
    pieces=[]
    if report["copied"]:pieces.append("Скопированы в data: "+", ".join(labels[x] for x in report["copied"])+".")
    if report["skipped"]:pieces.append("Не перенесены (не прошли проверку): "+", ".join(labels[x] for x in report["skipped"])+".")
    return " ".join(pieces)+" Старая папка сохранена и не изменена."
