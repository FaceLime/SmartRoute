"""Portable storage validation and explicit read-only legacy subscription access."""
from __future__ import annotations

import contextlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import secrets
import tempfile

from engine import Vault, atom
from updater import is_reparse

LAYOUT = {"schema": 1, "layout": "SmartRoute-portable"}
MARKER = ".portable-layout.json"
VERSION_DIR = re.compile(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)-[0-9a-f]{12}-[0-9a-f]{8}")


class PortableError(RuntimeError):
    """Fixed user-facing errors only; optional safe section code."""
    def __init__(self,message,section=None):super().__init__(message);self.section=section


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


# WebView2 owns these disposable profiles. Never reopen old profiles, which
# can legitimately contain product-specific ACLs after an elevated session.
_CACHE_NAME=re.compile(r"webview-session-[0-9a-f]{24}")
def _cache_name(name):return name=="webview" or bool(_CACHE_NAME.fullmatch(name))

def _category(data,path):
    try:
        parts=Path(path).relative_to(data).parts
        name=parts[0] if parts else ""
    except (TypeError,ValueError):name=""
    if name=="settings.dpapi":return "настройки и подписки"
    if name=="tun-recovery.json":return "восстановление TUN"
    if name.startswith("history.sqlite3"):return "история"
    if name=="core":return "ядра"
    if name in ("updates","versions"):return "обновления"
    if _cache_name(name):return "кэш WebView2"
    if name in ("",MARKER,"instance.lock"):return "корень data"
    return "прочие данные"

def _inaccessible(data,path):
    category=_category(data,path)
    return PortableError("Не удалось безопасно проверить папку data (раздел: "+category+"). "
        "Проверьте доступ текущей учётной записи Windows к папке SmartRoute. Данные не удалены.","updates" if category=="обновления" else None)

def _inspect(data,path,missing=False):
    try:info=Path(path).lstat()
    except FileNotFoundError:
        if missing:return None
        raise _inaccessible(data,path) from None
    except OSError:raise _inaccessible(data,path) from None
    if stat.S_ISLNK(info.st_mode) or bool(getattr(info,"st_file_attributes",0)&0x400):
        raise PortableError("В папке data обнаружена ссылка или перенаправление (раздел: "+_category(data,path)+"). Запуск остановлен, данные не изменены.")
    return info

def _scan_tree(data,folder,skip_old_cache):
    def failed(error):raise _inaccessible(data,getattr(error,"filename",None) or folder) from None
    for root,dirs,files in os.walk(folder,topdown=True,followlinks=False,onerror=failed):
        parent=Path(root)
        for name in dirs+files:
            path=parent/name;info=_inspect(data,path)
            if skip_old_cache and parent==data and _cache_name(name):
                if not stat.S_ISDIR(info.st_mode):
                    raise PortableError("Путь кэша WebView2 не является обычной папкой. Данные не изменены.")
                if name in dirs:dirs.remove(name)

def validate_data_root(data):
    """Reject reparse points and inaccessible sensitive paths before any writes.

    A prior WebView2 profile is the ONLY opaque subtree: its root is inspected
    but its contents are never read/reused. Fresh random sessions are isolated.
    """
    data=Path(data);info=_inspect(data,data,missing=True)
    if info is None:return
    if not stat.S_ISDIR(info.st_mode):raise PortableError("Путь data не является папкой.")
    _scan_tree(data,data,True)

def validate_update_repair_root(data):
    """Only for the explicit recovery child, never ordinary application launch."""
    data=Path(data)
    info=_inspect(data,data)
    if not stat.S_ISDIR(info.st_mode) or not _valid_marker(data):raise PortableError("Не подтверждена исходная portable-папка. Данные не изменены.")
    for name in ("updates","versions","instance.lock"):
        info=_inspect(data,data/name,missing=True)
        if info is not None and not (stat.S_ISREG(info.st_mode) if name=="instance.lock" else stat.S_ISDIR(info.st_mode)):
            raise PortableError("Небезопасный путь восстановления обновлений. Данные не изменены.")

def _probe_directory(data,path):
    """Create/delete own empty probe only, never modify existing app data."""
    try:
        info=_inspect(data,path)
        if not stat.S_ISDIR(info.st_mode):raise _inaccessible(data,path)
        fd,name=tempfile.mkstemp(prefix=".access-probe-",dir=path)
        try:os.close(fd)
        finally:Path(name).unlink()
    except PortableError:raise
    except OSError:raise _inaccessible(data,path) from None

def check_data_access(data):
    """Detect inaccessible existing mutable storage without changing ACLs."""
    data=Path(data);_probe_directory(data,data)
    for name in ("settings.dpapi","history.sqlite3","history.sqlite3-wal","history.sqlite3-shm","history.sqlite3-journal"):
        path=data/name;info=_inspect(data,path,missing=True)
        if info is None:continue
        if not stat.S_ISREG(info.st_mode):raise _inaccessible(data,path)
        try:
            # Opening without truncation confirms required access; no write.
            with path.open("rb" if name=="settings.dpapi" else "r+b") as f:f.read(1)
        except OSError:raise _inaccessible(data,path) from None
    for name in ("core","core/runtime","core/xray","updates"):
        path=data/name
        if _inspect(data,path,missing=True) is not None:_probe_directory(data,path)

def create_webview_session(data):
    """New per-process private profile, never reuse earlier elevated cache."""
    data=Path(data)
    validate_data_root(data)
    for _ in range(5):
        path=data/("webview-session-"+secrets.token_hex(12))
        try:path.mkdir()
        except FileExistsError:continue
        except OSError:raise _inaccessible(data,path) from None
        info=_inspect(data,path)
        if not stat.S_ISDIR(info.st_mode):raise _inaccessible(data,path)
        _probe_directory(data,path)
        return path
    raise PortableError("Не удалось выделить новый кэш WebView2. Данные не изменены.")

def cleanup_webview_session(data,path,identity):
    """Clean only this process's fresh cache if safe; never touch old profiles."""
    data=Path(data);path=Path(path)
    if path.parent!=data or not _CACHE_NAME.fullmatch(path.name):return False
    try:
        root=_inspect(data,data,missing=True)
        if root is None or not stat.S_ISDIR(root.st_mode):return False
        info=_inspect(data,path,missing=True)
        if info is None:return True
        if not stat.S_ISDIR(info.st_mode) or not info.st_ino or (info.st_dev,info.st_ino)!=identity:return False
        _scan_tree(data,path,False)
        again=_inspect(data,path)
        if (again.st_dev,again.st_ino)!=identity:return False
        shutil.rmtree(path)
        return True
    except (PortableError,OSError):return False

def resolve_data_root(entry, frozen=False, legacy=None):
    """Resolve solely from known executable/script path and strict on-disk layout."""
    entry=Path(os.path.abspath(entry));folder=entry.parent
    if legacy is not None and _under(entry,legacy):
        raise PortableError(
            "Эта сборка находится в старом каталоге LocalAppData. Скачай чистый Portable-Windows ZIP "
            "с https://github.com/FaceLime/SmartRoute/releases/latest, распакуй в выбранную папку SmartRoute "
            "и запусти SmartRoute.exe. Либо скопируй папку native целиком в выбранную папку. "
            "Старые данные не удалены. Импорт старых подписок возможен только по явной команде в пустой новой data."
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


def prepare_data_root(data,legacy=None,dev=False):
    """Blank portable data is authoritative; NEVER automatically restore legacy."""
    data=Path(data)
    validate_data_root(data)
    data.mkdir(parents=True,exist_ok=True)
    marker=data/MARKER
    if is_reparse(marker) or (marker.exists() and not _valid_marker(data)):
        raise PortableError("Маркер portable-папки повреждён; данные не изменены.")
    existing=any(p.name not in ("instance.lock",MARKER) and not _cache_name(p.name) for p in data.iterdir())
    if not marker.exists():atom(marker,json.dumps(LAYOUT).encode())
    return {"status":"existing" if existing else "new","copied":[],"skipped":[]}

def legacy_available(legacy,data):
    """Local availability only; no vault content is read without explicit consent."""
    try:
        if legacy is None:return False
        legacy=Path(legacy)
        if _under(data,legacy) or _under(legacy,data) or is_reparse(legacy):return False
        return _safe_regular(legacy/"settings.dpapi",20*1024*1024)
    except (OSError,ValueError):return False

def load_legacy_settings(legacy,data,dev=False):
    """Explicit, read-only snapshot of previous local-user vault, under old lock."""
    if not legacy_available(legacy,data):
        raise PortableError("Старое хранилище подписок не найдено или недоступно.")
    legacy=Path(legacy)
    try:
        with _legacy_lock(legacy):
            vault=legacy/"settings.dpapi"
            if not _safe_regular(vault,20*1024*1024):raise ValueError()
            value=Vault(vault,dev).load()
            if not isinstance(value,dict) or not isinstance(value.get("subs"),list):raise ValueError()
            return value
    except PortableError:raise
    except Exception:raise PortableError("Не удалось открыть старое хранилище текущего пользователя. Старые данные не изменены.") from None

def migration_message(report):
    if not report or (not report.get("copied") and not report.get("skipped")):return ""
    labels={"settings":"настройки и подписки","subscriptions":"подписки","history":"история","core":"архив ядра"}
    pieces=[]
    if report["copied"]:pieces.append("Скопированы в data: "+", ".join(labels[x] for x in report["copied"])+".")
    if report["skipped"]:pieces.append("Не перенесены (не прошли проверку): "+", ".join(labels[x] for x in report["skipped"])+".")
    return " ".join(pieces)+" Старая папка сохранена и не изменена."
