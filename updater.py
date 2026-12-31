"""Public-release updater; no subscription, core or system networking access.

Metadata is accepted only from official GitHub HTTPS releases (REST fallback). A selected mirror
can supply public ZIP bytes, never the trusted digest. Download and installation
are distinct user actions; installation prepares a version directory, and the
desktop launcher starts the new Start.cmd only after the old instance exits.
"""
from __future__ import annotations

import contextlib
import email.utils
import ssl
import copy
import hashlib
import json
import math
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
import zipfile

from engine import atom
from routing import UserError
from update_acl import UpdateAccessError, grant_update_read, elevated_update_user, locked_path, VerifiedHandles

REPO = "FaceLime/SmartRoute"
API_URL = "https://api.github.com/repos/" + REPO + "/releases/latest"
GITHUB = "https://github.com/" + REPO + "/releases/download/"
LATEST_URL = "https://github.com/" + REPO + "/releases/latest"
TAG_URL = "https://github.com/" + REPO + "/releases/tag/"
MANIFEST_NAME = "SmartRoute-update.json"
LIVE_MANIFEST = "SmartRoute-live-ui.json"
LIVE_SESSION_PROTOCOL = 1
LIVE_OWNER_API = 1
CDN_HOSTS = frozenset(("release-assets.githubusercontent.com", "objects.githubusercontent.com", "github-releases.githubusercontent.com"))
MIRRORS = ("gh-proxy.com", "gh-proxy.org")
SOURCES = ("github", "auto", "proxy")
MAX_META = 1_000_000
MAX_ASSET = 100 * 1024 * 1024
MAX_EXPANDED = 160 * 1024 * 1024
MAX_FILE = 32 * 1024 * 1024
MAX_ENTRIES = 1000
REQUIRED = {
    "Start.cmd", "Rollback.cmd", "Setup.cmd", "requirements-desktop.txt", "desktop.py", "app.py",
    "engine.py", "routing.py", "updater.py", "web/index.html", "web/app.js", "web/style.css",
}
DEFAULT_SETTINGS = {"auto": True, "source": "github", "mirror": "gh-proxy.com"}


class UpdateError(UserError):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


def fail(code, message):
    raise UpdateError(code, message)


def semver(value):
    if not isinstance(value, str) or not re.fullmatch(r"(?:0|[1-9][0-9]{0,7})\.(?:0|[1-9][0-9]{0,7})\.(?:0|[1-9][0-9]{0,7})", value):
        fail("invalid_version", "Некорректная стабильная версия релиза.")
    return tuple(int(p) for p in value.split("."))


def clean_notes(value):
    if not isinstance(value, str):
        return ""
    # Show public Markdown as plain text in the UI, never as executable markup.
    return "".join(c for c in value[:16000] if c in "\n\r\t" or ord(c) >= 32)


def parse_release(doc, current="0.2.14", portable=None):
    """Validate official release metadata; caller must use official TLS endpoints."""
    semver(current)
    if not isinstance(doc, dict):
        fail("invalid_metadata", "GitHub вернул некорректные данные релиза.")
    if doc.get("draft") is not False or doc.get("prerelease") is not False:
        fail("unstable_release", "Черновые и предварительные релизы не устанавливаются.")
    tag = doc.get("tag_name")
    if not isinstance(tag, str) or not tag.startswith("v"):
        fail("invalid_version", "Тег релиза должен иметь формат vX.Y.Z.")
    version = tag[1:]
    semver(version)
    assets = doc.get("assets")
    if not isinstance(assets, list):
        fail("invalid_metadata", "GitHub не предоставил список файлов релиза.")
    if portable is None:
        portable=any(isinstance(a,dict) and a.get("name")==f"SmartRoute-{version}-Portable-Windows.zip" for a in assets)
    name = f"SmartRoute-{version}{'-Portable' if portable else ''}-Windows.zip"
    url = f"{GITHUB}{tag}/{name}"
    matches = [a for a in assets if isinstance(a, dict) and a.get("name") == name]
    if len(matches) != 1:
        fail("asset_missing", "В релизе отсутствует единственный официальный Windows ZIP.")
    asset = matches[0]
    if asset.get("state") != "uploaded" or asset.get("browser_download_url") != url:
        fail("invalid_asset", "Адрес или состояние файла релиза не соответствует официальному GitHub.")
    digest = asset.get("digest")
    if not isinstance(digest, str) or not re.fullmatch(r"sha256:[0-9a-fA-F]{64}", digest):
        fail("digest_missing", "GitHub не предоставил SHA-256 файла. Установка заблокирована.")
    size = asset.get("size")
    if type(size) is not int or not 1 <= size <= MAX_ASSET:
        fail("invalid_size", "Размер файла релиза вне допустимого диапазона.")
    date = doc.get("published_at")
    if not isinstance(date, str) or not re.fullmatch(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z", date):
        date = None
    return {"version": version, "tag": tag, "notes": clean_notes(doc.get("body")),
            "published_at": date, "asset_name": name, "url": url,
            "sha256": digest.split(":", 1)[1].lower(), "size": size, "portable":bool(portable)}


def _cached_release(value):
    """Treat local cache as a hint only; operations always re-fetch official metadata."""
    if not isinstance(value, dict):
        return None
    try:
        version = value["version"]
        tag = value["tag"]
        if tag != "v" + version: return None
        portable=value.get("asset_name")==f"SmartRoute-{version}-Portable-Windows.zip"
        name = f"SmartRoute-{version}{'-Portable' if portable else ''}-Windows.zip"
        return parse_release({"draft":False,"prerelease":False,"tag_name":tag,
            "body":value.get("notes"),"published_at":value.get("published_at"), "assets":[{
            "name":name,"state":"uploaded","size":value["size"],"digest":"sha256:"+value["sha256"],
            "browser_download_url":value["url"]}]},portable=portable)
    except (UpdateError, KeyError, TypeError):
        return None


def same_asset(a, b):
    return bool(a and b and all(a[k] == b[k] for k in ("version", "url", "sha256", "size")))


def valid_public_asset(public_url):
    if not isinstance(public_url,str):return False
    match=re.fullmatch(re.escape(GITHUB)+r"v([0-9.]+)/SmartRoute-([0-9.]+)(?:-Portable)?-Windows\.zip",public_url)
    if not match or match[1]!=match[2]:return False
    try:semver(match[1]);return True
    except UpdateError:return False


def source_plan(source, mirror, public_url):
    if source not in SOURCES or mirror not in MIRRORS:
        fail("invalid_source", "Выберите GitHub или один из двух разрешённых прокси.")
    # Validate that the only forwarded URL is exactly the public release asset.
    if not valid_public_asset(public_url):
        fail("invalid_asset", "Допускаются только публичные ZIP-релизы SmartRoute.")
    proxy = (mirror, "https://" + mirror + "/" + public_url)
    direct = ("github", public_url)
    return [direct] if source == "github" else [proxy] if source == "proxy" else [direct, proxy]


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class _AssetRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self, initial_host):
        self.initial_host = initial_host

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        target = urllib.parse.urlsplit(newurl)
        previous = urllib.parse.urlsplit(req.full_url)
        allowed = {"github.com", "release-assets.githubusercontent.com", "objects.githubusercontent.com",
                   "github-releases.githubusercontent.com"}
        # A mirror may redirect to its own host or public GitHub CDN. An official
        # download must never be redirected to a mirror (especially a signed CDN URL).
        if previous.hostname == self.initial_host and self.initial_host in MIRRORS:
            allowed.add(self.initial_host)
        try:
            valid = (target.scheme == "https" and target.hostname in allowed and
                     not target.username and not target.password and not target.fragment and
                     target.port in (None, 443))
        except ValueError:
            valid = False
        if not valid:
            fail("unsafe_redirect", "Источник попытался перенаправить загрузку на недоверенный адрес.")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _latest_tag(location):
    if not isinstance(location,str):
        fail("unsafe_redirect","GitHub не предоставил канонический адрес релиза.")
    if location.startswith("/"+REPO+"/releases/tag/"):
        location="https://github.com"+location
    if not location.startswith(TAG_URL):
        fail("unsafe_redirect","Недоверенное перенаправление страницы релиза GitHub.")
    tag=location[len(TAG_URL):]
    if not tag.startswith("v"):
        fail("invalid_version","Некорректный стабильный тег релиза.")
    semver(tag[1:])
    return tag


def _json_metadata(raw):
    if len(raw)>MAX_META:
        fail("metadata_size","Ответ GitHub слишком большой.")
    try:return json.loads(raw.decode("utf-8"))
    except (UnicodeError,ValueError):
        fail("invalid_metadata","GitHub вернул некорректные данные релиза.")


def parse_manifest(doc,tag):
    """The versioned official artifact is not a cache or mirror checksum."""
    if not isinstance(doc,dict) or type(doc.get("schema")) is not int or doc["schema"]!=1 or doc.get("repo")!=REPO or doc.get("tag_name")!=tag:
        fail("invalid_metadata","Манифест GitHub не соответствует репозиторию, версии или формату.")
    parse_release(doc,portable=False)
    parse_release(doc,portable=True)
    return doc


def _manifest_url_ok(url,original):
    if url==original:return True
    try:
        target=urllib.parse.urlsplit(url)
        return bool(target.scheme=="https" and target.hostname in CDN_HOSTS and target.port in (None,443)
                    and not target.username and not target.password and not target.fragment and target.path not in ("","/"))
    except ValueError:return False


class _ManifestRedirect(urllib.request.HTTPRedirectHandler):
    def __init__(self,url):self.url=url
    def redirect_request(self,req,fp,code,msg,headers,newurl):
        if not _manifest_url_ok(newurl,self.url):
            fail("unsafe_redirect","Недоверенное перенаправление манифеста GitHub.")
        return super().redirect_request(req,fp,code,msg,headers,newurl)


class GitHubTransport:
    """No Authorization headers, no private data, TLS validation remains enabled."""
    def __init__(self,clock=time.time):
        self.clock=clock
        self.api_retry_until=0
        self.api_retry_code="api_rate_limit"

    @staticmethod
    def _request(url,accept):
        return urllib.request.Request(url,headers={"User-Agent":"SmartRoute-Updater","Accept":accept})

    @staticmethod
    def _tls_error(error):
        reason=getattr(error,"reason",error)
        return isinstance(reason,ssl.SSLError)

    @staticmethod
    def _transient_http(error):
        return error.code in (408,429,500,502,503,504)

    def _latest(self):
        try:
            request=self._request(LATEST_URL,"text/html")
            with urllib.request.build_opener(_NoRedirect()).open(request,timeout=20):
                fail("invalid_metadata","GitHub не перенаправил страницу последнего релиза на стабильный тег.")
        except urllib.error.HTTPError as error:
            if error.code in (301,302,303,307,308):
                try:return _latest_tag(error.headers.get("Location"))
                finally:error.close()
            try:
                if error.code==404 or self._transient_http(error):return None
                if error.code==403:fail("github_denied","GitHub отклонил доступ к странице релиза.")
                fail("github_unavailable","Страница релиза GitHub недоступна.")
            finally:error.close()
        except (OSError,ValueError,urllib.error.URLError) as error:
            if self._tls_error(error):fail("github_tls","Не удалось проверить TLS GitHub.")
            return None

    def _manifest(self,tag):
        url=f"{GITHUB}{tag}/{MANIFEST_NAME}"
        try:
            req=self._request(url,"application/octet-stream")
            with urllib.request.build_opener(_ManifestRedirect(url)).open(req,timeout=20) as response:
                if not _manifest_url_ok(response.geturl(),url):
                    fail("unsafe_redirect","Манифест получен с недоверенного адреса.")
                length=response.headers.get("Content-Length")
                if length is not None and (not length.isdigit() or int(length)>MAX_META):
                    fail("metadata_size","Манифест GitHub слишком большой.")
                raw=response.read(MAX_META+1)
            return parse_manifest(_json_metadata(raw),tag)
        except urllib.error.HTTPError as error:
            try:
                if error.code==404 or self._transient_http(error):return None
                if error.code==403:fail("github_denied","GitHub отклонил доступ к манифесту релиза.")
                fail("github_unavailable","Манифест GitHub недоступен.")
            finally:error.close()
        except (OSError,ValueError,urllib.error.URLError) as error:
            if self._tls_error(error):fail("github_tls","Не удалось проверить TLS GitHub.")
            return None

    def _backoff(self,error,code):
        now=self.clock();delays=[60 if code=="api_rate_limit" else 300]
        retry=error.headers.get("Retry-After")
        if retry:
            try:
                delay=float(retry)
                if math.isfinite(delay):delays.append(delay)
            except ValueError:
                try:delays.append(email.utils.parsedate_to_datetime(retry).timestamp()-now)
                except (ValueError,TypeError,OverflowError):pass
        reset=error.headers.get("X-RateLimit-Reset")
        if reset:
            try:
                delay=float(reset)-now
                if math.isfinite(delay):delays.append(delay)
            except ValueError:pass
        self.api_retry_until=now+min(21600,max(delays))
        self.api_retry_code=code

    def _api_wait(self):
        if self.clock()<self.api_retry_until:
            if self.api_retry_code=="api_denied":
                fail("api_denied","Официальный API GitHub отклонил доступ. Повторите позже.")
            fail("api_rate_limit","GitHub ограничил запросы к API. Повторите позже; повторные запросы временно приостановлены.")

    def _api(self):
        self._api_wait()
        try:
            req=urllib.request.Request(API_URL,headers={
                "User-Agent":"SmartRoute-Updater","Accept":"application/vnd.github+json",
                "X-GitHub-Api-Version":"2022-11-28",
            })
            with urllib.request.build_opener(_NoRedirect()).open(req,timeout=20) as response:
                if response.geturl()!=API_URL:
                    fail("invalid_metadata","Метаданные получены не с официального API GitHub.")
                raw=response.read(MAX_META+1)
            result=_json_metadata(raw)
            self.api_retry_until=0
            return result
        except urllib.error.HTTPError as error:
            try:
                if error.code==404:fail("no_release","На GitHub ещё нет опубликованного релиза SmartRoute.")
                if error.code in (403,429):
                    rate=(error.code==429 or error.headers.get("X-RateLimit-Remaining")=="0" or bool(error.headers.get("Retry-After")))
                    if not rate:
                        try:
                            detail=json.loads(error.read(4096).decode("utf-8"))
                            message=detail.get("message","") if isinstance(detail,dict) else ""
                            rate=isinstance(message,str) and ("rate limit" in message.lower() or "rate-limit" in message.lower())
                        except (OSError,ValueError,UnicodeError):pass
                    code="api_rate_limit" if rate else "api_denied"
                    self._backoff(error,code)
                    self._api_wait()
                fail("api_unavailable","Официальный API GitHub недоступен. Проверьте текущее подключение.")
            finally:error.close()
        except (OSError,ValueError,urllib.error.URLError) as error:
            if self._tls_error(error):fail("github_tls","Не удалось проверить TLS GitHub.")
            fail("api_unavailable","Не удалось связаться с официальным API GitHub по HTTPS.")

    def metadata(self):
        tag=self._latest()
        if tag:
            manifest=self._manifest(tag)
            if manifest is not None:return manifest
        # Older releases lack the manifest. Transient availability errors also
        # permit the official REST endpoint, but malformed/unsafe metadata never does.
        doc=self._api()
        if tag and (not isinstance(doc,dict) or doc.get("tag_name")!=tag):
            fail("invalid_metadata","GitHub вернул несовпадающий тег релиза. Повторите проверку позже.")
        return doc

    def download(self, url, destination, max_bytes, cancel_event):
        host = urllib.parse.urlsplit(url).hostname
        if not (valid_public_asset(url) or any(url.startswith("https://"+mirror+"/") and valid_public_asset(url[len("https://"+mirror+"/"):]) for mirror in MIRRORS)):
            fail("invalid_source", "Недоверенный источник загрузки.")
        deadline = time.monotonic() + 180
        total = 0
        try:
            req = urllib.request.Request(url, headers={"User-Agent":"SmartRoute-Updater", "Accept":"application/octet-stream"})
            with urllib.request.build_opener(_AssetRedirect(host)).open(req, timeout=20) as response:
                declared = response.headers.get("Content-Length")
                if declared is not None and (not declared.isdigit() or int(declared) > max_bytes):
                    fail("download_size", "Размер ответа не соответствует официальному файлу.")
                with Path(destination).open("wb") as file:
                    while True:
                        if cancel_event.is_set():
                            fail("cancelled", "Загрузка отменена.")
                        if time.monotonic() > deadline:
                            fail("download_timeout", "Истекло время загрузки.")
                        chunk = response.read(64 * 1024)
                        if not chunk: break
                        total += len(chunk)
                        if total > max_bytes:
                            fail("download_size", "Источник вернул слишком большой файл.")
                        file.write(chunk)
        except UpdateError:
            raise
        except (OSError, ValueError, urllib.error.URLError):
            fail("download_unavailable", "Источник загрузки недоступен.")


def is_reparse(path):
    try:
        s = Path(path).lstat()
        return stat.S_ISLNK(s.st_mode) or bool(getattr(s, "st_file_attributes", 0) & 0x400)
    except FileNotFoundError:
        return False


def safe_dir(path):
    path = Path(path)
    if is_reparse(path):
        fail("unsafe_local_path", "Папка обновлений перенаправлена. Выберите обычную папку данных.")
    path.mkdir(parents=True, exist_ok=True)
    if is_reparse(path) or not path.is_dir():
        fail("unsafe_local_path", "Папка обновлений недоступна.")
    return path


def verify_asset(path, release):
    path = Path(path)
    if is_reparse(path) or not path.is_file() or path.stat().st_size != release["size"]:
        fail("download_size", "Размер загруженного файла не совпадает с данными GitHub.")
    sha = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(256 * 1024), b""):
            sha.update(chunk)
    if sha.hexdigest() != release["sha256"]:
        fail("digest_mismatch", "SHA-256 не совпадает с официальным GitHub. Файл отклонён.")


def _archive_members(z,portable=False):
    infos = z.infolist()
    if not 1 <= len(infos) <= MAX_ENTRIES:
        fail("unsafe_zip", "Недопустимое количество файлов ZIP.")
    entries = []
    explicit = set()
    seen = {}
    total = 0
    for info in infos:
        original = info.orig_filename
        name = info.filename
        if original != name or "\\" in name or "\x00" in name:
            fail("unsafe_zip", "ZIP содержит недопустимое имя файла.")
        directory = info.is_dir()
        parts = name.rstrip("/").split("/")
        if not parts or parts[0] != "SmartRoute" or (len(parts) == 1 and not directory):
            fail("unsafe_zip", "В ZIP отсутствует ожидаемая корневая папка SmartRoute.")
        for p in parts:
            if (not re.fullmatch(r"[A-Za-z0-9._ -]{1,120}", p) or p in (".","..") or
                p.endswith((".", " ")) or re.fullmatch(r"(?:CON|PRN|AUX|NUL|COM[1-9]|LPT[1-9])", p.split(".")[0], re.I)):
                fail("unsafe_zip", "ZIP содержит недопустимый путь Windows.")
        if len("/".join(parts)) > 240:
            fail("unsafe_zip", "Слишком длинный путь в ZIP.")
        if info.flag_bits & 1:
            fail("unsafe_zip", "Зашифрованные файлы ZIP не поддерживаются.")
        ftype = stat.S_IFMT(info.external_attr >> 16)
        if ftype not in (0, stat.S_IFDIR if directory else stat.S_IFREG) or info.external_attr & 0x400:
            fail("unsafe_zip", "ZIP содержит ссылку или специальный файл.")
        key = "/".join(parts).casefold()
        if key in explicit:
            fail("unsafe_zip", "ZIP содержит повторяющиеся или конфликтующие пути.")
        explicit.add(key)
        for i in range(1,len(parts)+1):
            actual = "/".join(parts[:i])
            folded = actual.casefold()
            kind = "dir" if i < len(parts) or directory else "file"
            if folded in seen and seen[folded] != (actual,kind):
                fail("unsafe_zip", "ZIP содержит конфликт имён файлов Windows.")
            seen[folded] = (actual,kind)
        if info.file_size < 0 or info.file_size > MAX_FILE or (directory and info.file_size != 0):
            fail("unsafe_zip", "Размер файла внутри ZIP превышает лимит.")
        total += info.file_size
        if total > MAX_EXPANDED:
            fail("unsafe_zip", "Распакованный ZIP превышает допустимый размер.")
        entries.append((info,parts,directory))
    files = {"/".join(parts[1:]) for _,parts,directory in entries if not directory}
    if portable:
        required={"SmartRoute.exe","_internal/SmartRoute-release.json","_internal/python312.dll",
                  "_internal/web/index.html","_internal/web/app.js","_internal/web/style.css",
                  "_internal/third_party_notices/THIRD_PARTY_NOTICES.txt"}
        if not required<=files or any(f!="SmartRoute.exe" and not f.startswith("_internal/") for f in files):
            fail("invalid_package","Portable ZIP должен содержать SmartRoute.exe и только каталог _internal.")
        if any(len(parts)>1 and parts[1] not in ("SmartRoute.exe","_internal") for _,parts,_ in entries):
            fail("invalid_package","Portable ZIP содержит неожиданный каталог.")
    elif not REQUIRED <= files:
        fail("invalid_package", "В ZIP отсутствуют обязательные файлы SmartRoute.")
    return entries


def safe_extract(archive_path, destination, version, portable=False):
    """Validate then extract into a never-before-existing directory; no extractall."""
    semver(version)
    destination = Path(destination)
    if destination.exists() or is_reparse(destination):
        fail("unsafe_local_path", "Папка распаковки уже существует.")
    created = False
    try:
        with zipfile.ZipFile(archive_path, "r") as z:
            entries = _archive_members(z,portable)
            destination.mkdir()
            created = True
            for info,parts,directory in entries:
                target = destination.joinpath(*parts)
                if directory:
                    target.mkdir(parents=True,exist_ok=True)
                    continue
                target.parent.mkdir(parents=True,exist_ok=True)
                count = 0
                with z.open(info) as r, target.open("xb") as f:
                    for chunk in iter(lambda:r.read(64 * 1024),b""):
                        count += len(chunk)
                        if count > info.file_size or count > MAX_FILE:
                            fail("unsafe_zip", "Распакованный файл превышает допустимый размер.")
                        f.write(chunk)
                if count != info.file_size:
                    fail("unsafe_zip", "Размер распакованного файла не совпадает с ZIP.")
        app = destination / "SmartRoute"
        if portable:
            try:manifest=json.loads((app/"_internal"/"SmartRoute-release.json").read_text(encoding="utf-8"))
            except Exception:fail("invalid_package","В portable ZIP повреждён манифест релиза.")
            if manifest!={"schema":1,"layout":"portable","version":version,"python":"3.12","arch":"x64"}:
                fail("version_mismatch","Манифест portable-сборки не соответствует официальному релизу.")
            for binary in (app/"SmartRoute.exe",app/"_internal"/"python312.dll"):
                with binary.open("rb") as f:
                    if f.read(2)!=b"MZ":fail("invalid_package","В portable ZIP отсутствует корректный Windows-бинарник.")
            return app
        text = (app / "app.py").read_text(encoding="utf-8")
        if semver(version)>=(0,1,3) and not (app / "setup_deps.py").is_file():
            fail("invalid_package", "В ZIP отсутствует setup_deps.py для установки зависимостей.")
        declared = re.findall(r"^APP_VERSION\s*=\s*[\"']([0-9.]+)[\"']\s*$", text, flags=re.MULTILINE)
        if declared != [version]:
            fail("version_mismatch", "Версия приложения внутри ZIP не совпадает с тегом GitHub.")
        return app
    except UpdateError:
        if created: shutil.rmtree(destination,ignore_errors=True)
        raise
    except (OSError, ValueError, UnicodeError, zipfile.BadZipFile, RuntimeError):
        if created: shutil.rmtree(destination,ignore_errors=True)
        fail("invalid_package", "ZIP не прошёл проверку или не удалось безопасно распаковать файлы.")

def parse_live_manifest(raw,version):
    """Separate SHA-bound manifest, preserving the old portable manifest."""
    if raw is None:return None,"manifest_missing"
    try:
        if not isinstance(raw,bytes) or not 1<=len(raw)<=4096:raise ValueError()
        def pairs(items):
            result={}
            for k,v in items:
                if k in result:raise ValueError()
                result[k]=v
            return result
        doc=json.loads(raw.decode("utf-8"),object_pairs_hook=pairs)
        if not isinstance(doc,dict) or set(doc)!={"schema","layout","ui_version","session_protocol","owner_api","ui_only_compatible"}:raise ValueError()
        if type(doc["schema"]) is not int or doc["schema"]!=1 or doc["layout"]!="session-owner" or doc["ui_version"]!=version or type(doc["session_protocol"]) is not int or type(doc["owner_api"]) is not int or type(doc["ui_only_compatible"]) is not bool:raise ValueError()
        semver(doc["ui_version"])
    except (ValueError,TypeError,UnicodeError,UpdateError):return None,"manifest_invalid"
    if doc["session_protocol"]!=LIVE_SESSION_PROTOCOL or doc["owner_api"]!=LIVE_OWNER_API:return doc,"protocol_mismatch"
    if doc["ui_only_compatible"] is not True:return doc,"not_ui_compatible"
    return doc,None

def live_manifest_from_archive(archive,version,portable=True):
    if not portable:return None,"source_unsupported"
    try:
        with zipfile.ZipFile(archive,"r") as z:
            entries=_archive_members(z,True)
            info=next((info for info,parts,directory in entries if not directory and parts==["SmartRoute","_internal",LIVE_MANIFEST]),None)
            if info is None:return None,"manifest_missing"
            if info.file_size>4096:return None,"manifest_invalid"
            return parse_live_manifest(z.read(info),version)
    except (OSError,ValueError,zipfile.BadZipFile,RuntimeError,UpdateError):return None,"manifest_invalid"

def _verify_installed_tree(archive, folder, version,portable=False,strict=False,secure=None):
    """Verify all release files against the already SHA-verified ZIP before launch."""
    expected=set();expected_dirs=set()
    if secure is not None:secure.hold(folder,directory=True)
    with zipfile.ZipFile(archive,"r") as z:
        for info,parts,directory in _archive_members(z,portable):
            rel=PurePosixPath(*parts[1:]);target=folder.joinpath(*rel.parts)
            for i in range(1,len(rel.parts)):expected_dirs.add(PurePosixPath(*rel.parts[:i]).as_posix())
            if secure is not None:
                for i in range(1,len(rel.parts)):secure.hold(folder.joinpath(*rel.parts[:i]),directory=True)
                secure.hold(target,directory=directory or not rel.parts)
            if directory:
                if rel.parts:expected_dirs.add(rel.as_posix())
                if is_reparse(target) or not target.is_dir():fail("unsafe_local_path","Папка текущей версии повреждена.")
                continue
            expected.add(rel.as_posix())
            for i in range(1,len(rel.parts)):
                if is_reparse(folder.joinpath(*rel.parts[:i])):fail("unsafe_local_path","Папка текущей версии содержит ссылку.")
            if is_reparse(target) or not target.is_file() or target.stat().st_size!=info.file_size or strict and target.stat().st_nlink!=1:
                fail("installed_changed","Файлы установленной версии изменились или имеют дополнительную ссылку.")
            a=hashlib.sha256();b=hashlib.sha256()
            with z.open(info) as r,target.open("rb") as f:
                for chunk in iter(lambda:r.read(65536),b""):a.update(chunk)
                for chunk in iter(lambda:f.read(65536),b""):b.update(chunk)
            if a.digest()!=b.digest():fail("installed_changed","Файлы установленной версии изменились.")
    # Reject unexpected Python source/code alongside the archive. Local virtual
    # environment and caches are made by Start.cmd; they are not release assets.
    def scan_error(_):fail("installed_changed","Не удалось проверить все файлы установленной версии.")
    for walk_root,dirs,files in os.walk(folder,followlinks=False,onerror=scan_error if strict else None):
        parent=Path(walk_root)
        if not strict:dirs[:]=[d for d in dirs if d not in (".venv","__pycache__")]
        for d in dirs:
            if is_reparse(parent/d):fail("unsafe_local_path","Папка текущей версии содержит ссылку.")
            if strict and (parent/d).relative_to(folder).as_posix() not in expected_dirs:fail("installed_changed","Папка установленной версии содержит неожиданный каталог.")
        for name in files:
            p=parent/name
            if is_reparse(p) or strict and p.stat().st_nlink!=1:fail("unsafe_local_path","Папка текущей версии содержит ссылку.")
            if p.relative_to(folder).as_posix() not in expected:
                fail("installed_changed","Папка установленной версии содержит неожиданный файл.")
    return folder/("SmartRoute.exe" if portable else "Start.cmd")


def _verified_version_paths(archive,folder,version,portable,secure=None):
    # Use only exact archive member paths. Strict comparison rejects extras,
    # links and changed files before any ACL is modified.
    if secure is not None:secure.hold(archive,grantable=False)
    _verify_installed_tree(archive,folder,version,portable,strict=True,secure=secure)
    paths={Path(folder)}
    with zipfile.ZipFile(archive,"r") as z:
        for _,parts,_ in _archive_members(z,portable):
            for i in range(2,len(parts)+1):paths.add(Path(folder).joinpath(*parts[1:i]))
    return sorted(paths,key=lambda p:(len(p.parts),str(p)))
def _grant_asset_read(root,path,release,staging=False):
    try:
        sid=elevated_update_user(root)
        if sid is None:return 0
        with VerifiedHandles(root,sid) as verified:
            verified.hold(path);verify_asset(path,release)
            return verified.grant([path],staging=staging)
    except UpdateAccessError as e:fail("update_access",str(e))
def _grant_version_read(root,archive,folder,version,portable,staging=False):
    if os.name!="nt":return 0
    try:
        sid=elevated_update_user(root)
        if sid is None:return 0
        with VerifiedHandles(root,sid) as verified:
            return verified.grant(_verified_version_paths(archive,folder,version,portable,verified),staging=staging)
    except UpdateAccessError as e:fail("update_access",str(e))
def _repair_update_plan(root,transport,secure=None):
    """Explicit elevated migration of exact verified portable artifacts only.

    No file contents, pointers, settings or ownership are changed. Old ZIPs
    are self-consistency checked against their digest names and portable
    manifest; installed trees must match exactly. Official release validation
    remains independently required by the normal launcher/updater.
    """
    root=Path(root)
    updates=root/"updates";versions=root/"versions"
    archives={};plan=[]
    for folder in (updates,versions):
        if is_reparse(folder) or folder.exists() and not folder.is_dir():fail("unsafe_local_path","Папка обновлений перенаправлена.")
    if updates.exists():
        candidates=[p for p in updates.iterdir() if re.fullmatch(r"asset-[0-9a-f]{64}\.zip",p.name)]
        if len(candidates)>8:fail("update_access","Слишком много сохранённых ZIP для одной безопасной проверки. Права не изменены.")
        for path in candidates:
            m=re.fullmatch(r"asset-([0-9a-f]{64})\.zip",path.name)
            if not m:continue
            if is_reparse(path) or not path.is_file() or path.stat().st_nlink!=1 or not 1<=path.stat().st_size<=MAX_ASSET:fail("unsafe_local_path","Не подтверждён ZIP обновления.")
            digest=m[1]
            if secure is not None:secure.hold(path)
            with contextlib.nullcontext():
                verify_asset(path,{"sha256":digest,"size":path.stat().st_size})
                with zipfile.ZipFile(path,"r") as z:
                    _archive_members(z,True)
                    info=z.getinfo("SmartRoute/_internal/SmartRoute-release.json")
                    if info.file_size>4096:fail("invalid_package","Манифест ZIP обновления повреждён.")
                    manifest=json.loads(z.read(info));version=manifest.get("version");semver(version)
                    if manifest!={"schema":1,"layout":"portable","version":version,"python":"3.12","arch":"x64"}:fail("invalid_package","Манифест ZIP обновления повреждён.")
            # Obtain each exact official versioned manifest over validated TLS;
            # a local filename, pointer or self-crafted ZIP is not authority.
            doc=transport._manifest("v"+version)
            if doc is None:fail("github_unavailable","Не удалось получить официальный манифест версии для восстановления доступа. Права не изменены.")
            official=parse_release(doc,"0.0.0",portable=True)
            if official["version"]!=version or official["sha256"]!=digest or official["size"]!=path.stat().st_size:fail("digest_mismatch","ZIP не совпадает с официальным манифестом. Права не изменены.")
            archives[digest]=(path,version);plan.append(path)
    if versions.exists():
        folders=[p for p in versions.iterdir() if re.fullmatch(r"v(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)-[0-9a-f]{12}-[0-9a-f]{8}",p.name)]
        if len(folders)>8:fail("update_access","Слишком много сохранённых версий для одной безопасной проверки. Права не изменены.")
        for folder in folders:
            m=re.fullmatch(r"v((?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*))-([0-9a-f]{12})-[0-9a-f]{8}",folder.name)
            if not m:continue
            if is_reparse(folder) or not folder.is_dir():fail("unsafe_local_path","Версия обновления перенаправлена.")
            matching=[p for digest,(p,version) in archives.items() if digest.startswith(m[2]) and version==m[1]]
            if len(matching)!=1:fail("invalid_package","Не найден точный проверяемый ZIP установленной версии.")
            plan.extend(_verified_version_paths(matching[0],folder,m[1],True,secure))
    # If current.json refers to the current release, independently require its
    # recorded full digest and package match before changing any ACL.
    if (updates/"current.json").exists():
        if secure is not None:secure.hold(updates/"current.json",grantable=False)
        current_launcher(root,"0.0.0",require_new=False)
    if not plan:fail("update_access","Не найдены проверенные файлы обновления для восстановления.")
    return plan

def repair_update_access(root):
    root=Path(root)
    sid=elevated_update_user(root) if os.name=="nt" else None
    if sid is None:fail("update_access","Нужен подтверждённый исходный пользователь с правами администратора.")
    secure=(Path(os.path.abspath(root)),sid)
    # DPAPI vault, when present, must also belong to this same user. Read it
    # solely to verify decryption; no plaintext is retained, logged or written.
    settings=root/"settings.dpapi"
    if settings.exists() or is_reparse(settings):
        if is_reparse(settings) or not settings.is_file() or settings.stat().st_nlink!=1 or not 1<=settings.stat().st_size<=20*1024*1024:fail("update_access","Не подтверждено хранилище исходного пользователя.")
        try:
            from engine import dpapi
            with locked_path(settings,directory=False,verify=secure):value=dpapi(settings.read_bytes(),True);del value
        except Exception:fail("update_access","Не подтверждено хранилище исходного пользователя.")
    with VerifiedHandles(root,sid) as verified:
        plan=_repair_update_plan(root,GitHubTransport(),verified)
        return verified.grant(plan)

def current_launcher(root, current, require_new=True):
    """Resolve the current version pointer without accepting arbitrary paths."""
    semver(current);root=Path(root);updates=root/"updates";pointer=updates/"current.json"
    if not pointer.exists():return None
    if any(is_reparse(x) for x in (root,updates,pointer)) or pointer.stat().st_size>100000:
        fail("unsafe_pointer","Указатель текущей версии повреждён.")
    try:
        doc=json.loads(pointer.read_text(encoding="utf-8"))
        release=_cached_release(doc["release"]);directory=doc["directory"]
        if not release or not isinstance(directory,str):raise ValueError()
        if not re.fullmatch(r"v"+re.escape(release["version"])+r"-"+release["sha256"][:12]+r"-[0-9a-f]{8}",directory):raise ValueError()
        if require_new and semver(release["version"])<=semver(current):return None
        versions=root/"versions";folder=versions/directory
        if is_reparse(versions) or is_reparse(folder) or not folder.is_dir():raise ValueError()
        archive=updates/("asset-"+release["sha256"]+".zip")
        verify_asset(archive,release)
        return _verify_installed_tree(archive,folder,release["version"],release.get("portable",False))
    except UpdateError:raise
    except PermissionError:fail("update_access","Нет доступа к проверенным файлам обновления текущего пользователя Windows.")
    except Exception:fail("unsafe_pointer","Указатель текущей версии повреждён.")


def open_launcher(path):
    if os.name!="nt":return False
    # Shell opens a known, verified package's batch launcher. No command-line
    # composition or user-provided path is ever passed to cmd.exe.
    os.startfile(str(path))
    return True


class Updater:
    def __init__(self, root, current="0.2.14", transport=None, clock=time.time, shutdown=None,portable=True):
        semver(current)
        self.root = Path(root)
        self.current = current
        self.ui_current=current
        self.live_status="idle";self.live_compatible=None;self.live_version=None;self.live_reason=None
        self._live_stage=None;self._live_stage_record=None;self._live_commit=None
        self.portable=bool(portable)
        self.transport = transport if transport is not None else GitHubTransport(clock)
        self.clock = clock
        self.shutdown = shutdown if shutdown is not None else threading.Event()
        self.lock = threading.RLock()
        self.started = clock()
        self.worker = None
        self.busy = False
        self.operation = ""
        self.status = "idle"
        self.error = None
        self.progress = None
        self.settings = dict(DEFAULT_SETTINGS)
        self.available = None
        self.staged = None
        self.last_checked = None
        self.last_success = None
        self.history = []
        self.notes_by_version = {}
        self.launch_path = None
        self._download_path = None
        self.dir = self.root / "updates"
        self.state_path = self.dir / "state.json"
        self._load()

    def _load(self):
        try:
            if not self.state_path.exists() or is_reparse(self.root) or is_reparse(self.dir) or is_reparse(self.state_path):
                return
            if self.state_path.stat().st_size > 500000: return
            raw = json.loads(self.state_path.read_text(encoding="utf-8"))
            if not isinstance(raw,dict):return
            s = raw.get("settings", {})
            if isinstance(s,dict):
                if type(s.get("auto")) is bool:self.settings["auto"]=s["auto"]
                if s.get("source") in SOURCES:self.settings["source"]=s["source"]
                if s.get("mirror") in MIRRORS:self.settings["mirror"]=s["mirror"]
            for key in ("last_checked","last_success"):
                val=raw.get(key)
                if type(val) in (float,int) and math.isfinite(val) and 0<=val<=self.clock()+3600:setattr(self,key,val)
            if isinstance(self.transport,GitHubTransport):
                retry=raw.get("api_retry_until");code=raw.get("api_retry_code")
                if type(retry) in (float,int) and math.isfinite(retry) and self.clock()<retry<=self.clock()+21600 and code in ("api_rate_limit","api_denied"):
                    self.transport.api_retry_until=retry
                    self.transport.api_retry_code=code
            self.available=_cached_release(raw.get("available"))
            self.staged=_cached_release(raw.get("staged"))
            if self.available and self.available.get("portable")!=self.portable:self.available=None
            if self.staged and self.staged.get("portable")!=self.portable:self.staged=None
            if self.available and semver(self.available["version"])<=semver(self.current): self.available=None
            if not same_asset(self.available,self.staged):self.staged=None
            if self.staged:
                try:
                    verify_asset(self._cache_path(self.staged),self.staged)
                    self._set_live_compatibility(self.staged,self._cache_path(self.staged))
                except (UpdateError,OSError):self.staged=None
            rows=raw.get("history",[])
            if isinstance(rows,list):
                for row in rows[-30:]:
                    if not isinstance(row,dict): continue
                    try:
                        semver(row["version"])
                        if row["event"] not in ("downloaded","installed","activated","ui_activated") or type(row["time"]) not in (float,int) or not math.isfinite(row["time"]):continue
                        self.history.append({"event":row["event"],"version":row["version"],"time":row["time"],"source":row.get("source") if row.get("source") in ("github",*MIRRORS) else None})
                    except (KeyError,UpdateError):continue
            notes=raw.get("notes",{})
            if isinstance(notes,dict):
                for v,n in list(notes.items())[-10:]:
                    try:semver(v);self.notes_by_version[v]=clean_notes(n)
                    except UpdateError:pass
            self.status="staged" if self.staged else "available" if self.available else "idle"
            if any(r["event"]=="installed" and r["version"]==self.current for r in self.history) and not any(r["event"]=="activated" and r["version"]==self.current for r in self.history):
                self.history.append({"event":"activated","version":self.current,"time":self.clock(),"source":None})
                self._save()
        except (OSError,ValueError,TypeError,UpdateError):
            # A damaged updater cache must never prevent SmartRoute from opening.
            self.status="idle"

    def _save(self):
        if self.shutdown.is_set(): return
        safe_dir(self.root);safe_dir(self.dir)
        data={"schema":1,"settings":self.settings,"available":self.available,"staged":self.staged,
              "last_checked":self.last_checked,"last_success":self.last_success,
              "history":self.history[-30:],"notes":dict(list(self.notes_by_version.items())[-10:])}
        if isinstance(self.transport,GitHubTransport):
            data.update(api_retry_until=self.transport.api_retry_until,api_retry_code=self.transport.api_retry_code)
        try:atom(self.state_path,json.dumps(data,ensure_ascii=False,allow_nan=False).encode("utf-8"))
        except OSError:fail("local_write_failed","Не удалось сохранить состояние обновлений.")

    def snapshot(self):
        with self.lock:
            progress=copy.deepcopy(self.progress)
            if progress and progress.get("phase")=="download" and self._download_path:
                try:progress["downloaded"]=min(self._download_path.stat().st_size,progress["size"])
                except OSError:progress["downloaded"]=0
            return copy.deepcopy({"current":self.current,"available":self.available,"staged":self.staged,
                "settings":self.settings,"last_checked":self.last_checked,"status":self.status,
                "error":self.error,"busy":self.busy,"operation":self.operation,"progress":progress,
                "history":list(reversed(self.history[-30:])),"current_notes":self.notes_by_version.get(self.ui_current,""),
                "backend_current":self.current,"ui_current":self.ui_current,
                "live":{"status":self.live_status,"compatible":self.live_compatible,"candidate_version":self.live_version,"reason":self.live_reason,
                        "backend_restart_required":self.ui_current!=self.current or self.live_status=="deferred"}})

    def save_settings(self, auto, source, mirror):
        if type(auto) is not bool or source not in SOURCES or mirror not in MIRRORS:
            fail("invalid_settings","Некорректные настройки источника обновлений.")
        with self.lock:
            if self.shutdown.is_set():fail("cancelled","Приложение завершает работу.")
            if self.busy or self._live_stage is not None or self._live_commit is not None:fail("busy","Дождитесь завершения обновления.")
            previous=self.settings
            self.settings={"auto":auto,"source":source,"mirror":mirror}
            try:self._save()
            except Exception:self.settings=previous;raise

    @contextlib.contextmanager
    def _operation(self,action):
        with self.lock:
            if self.shutdown.is_set():fail("cancelled","Приложение завершает работу.")
            if self.busy or (self._live_stage is not None or self._live_commit is not None) and action!="live_committing":fail("busy","Операция обновления уже выполняется.")
            self.busy=True;self.operation=action;self.status=action;self.error=None;self.progress=None
        try:
            yield
        except UpdateError as e:
            with self.lock:
                self.status="error";self.error={"code":e.code,"message":str(e)}
                if action in ("live_staging","live_committing"):self.live_status="failed";self.live_reason=e.code
                if action=="installing" and e.code in ("not_staged","download_size","digest_mismatch","invalid_package","unsafe_zip","version_mismatch"):
                    self.staged=None
                    try:self._save()
                    except UpdateError:pass
            raise
        except Exception:
            with self.lock:
                self.status="error";self.error={"code":"update_failed","message":"Не удалось выполнить операцию обновления."}
                if action in ("live_staging","live_committing"):self.live_status="failed";self.live_reason="update_failed"
            fail("update_failed","Не удалось выполнить операцию обновления.")
        finally:
            with self.lock:self.busy=False;self.operation="";self.progress=None;self._download_path=None

    def _official(self):
        with self.lock:self.last_checked=self.clock()
        try:
            release = parse_release(self.transport.metadata(),self.ui_current,portable=self.portable)
        except Exception:
            with self.lock:self._save()
            raise
        with self.lock:
            if self.shutdown.is_set():fail("cancelled","Приложение завершает работу.")
            self.last_success=self.last_checked
            self.notes_by_version[release["version"]]=release["notes"]
            self.available=release if semver(release["version"])>semver(self.ui_current) else None
            if not same_asset(self.available,self.staged):
                self.staged=None
                if self.live_status not in ("candidate_pending","live_committing"):
                    # Compatibility belongs only to the verified downloaded
                    # candidate, not a later official release seen in metadata.
                    if self.available is not None or self.live_status!="active":
                        self.live_compatible=None;self.live_version=None;self.live_reason=None
                    if self.live_status!="active":self.live_status="idle"
            self._save()
        return release

    def check(self):
        with self._operation("checking"):
            self._official()
            with self.lock:self.status="staged" if self.staged else "available" if self.available else "up_to_date"
        return self.snapshot()

    def _require_new(self, expected):
        self._official()
        with self.lock:
            release=self.available
            if not release:fail("up_to_date","Более новой стабильной версии нет.")
            if expected is not None and expected!=release["version"]:
                fail("release_changed","Доступен другой релиз. Проверьте его примечания и повторите действие.")
            return copy.deepcopy(release)

    def _cache_path(self, release):
        return self.dir / ("asset-"+release["sha256"]+".zip")

    def download(self, version=None):
        with self._operation("downloading"):
            with self.lock:
                shown=copy.deepcopy(self.available)
                source=self.settings["source"];mirror=self.settings["mirror"]
            wanted=version or (shown or {}).get("version")
            release=self._require_new(wanted)
            if shown and not same_asset(shown,release):
                fail("release_changed","Файл релиза изменился. Проверьте его и повторите загрузку.")
            safe_dir(self.root);safe_dir(self.dir)
            last=None;completed=False
            for label,url in source_plan(source,mirror,release["url"]):
                with self.lock:self.progress={"phase":"download","source":label,"size":release["size"],"downloaded":0}
                with tempfile.TemporaryDirectory(prefix="download-",dir=self.dir) as temporary:
                    path=Path(temporary)/"asset.zip"
                    with self.lock:self._download_path=path
                    try:
                        self.transport.download(url,path,release["size"],self.shutdown)
                    except (OSError,urllib.error.URLError):
                        last=UpdateError("download_unavailable","Источник загрузки недоступен.")
                        continue
                    except UpdateError as e:
                        last=e
                        if e.code in ("download_unavailable","download_timeout"):continue
                        raise
                    verify_asset(path,release)
                    with self.lock:self.progress={"phase":"verify","source":label,"size":release["size"]}
                    safe_extract(path,Path(temporary)/"unpacked",release["version"],release["portable"])
                    with self.lock:
                        if self.shutdown.is_set():fail("cancelled","Приложение завершает работу.")
                        cache=self._cache_path(release)
                        if is_reparse(cache):fail("unsafe_local_path","Кэш обновления перенаправлен.")
                        _grant_asset_read(self.root,path,release,staging=True)
                        os.replace(path,cache)
                        self.staged=release
                        self._set_live_compatibility(release,cache)
                        self.history.append({"event":"downloaded","version":release["version"],"time":self.clock(),"source":label})
                        self.status="staged"
                        self._save()
                    completed=True
                    break
            if not completed:
                if last:raise last
                fail("download_unavailable","Не удалось скачать обновление.")
        return self.snapshot()

    def _set_live_compatibility(self,release,archive):
        _,reason=live_manifest_from_archive(archive,release["version"],release["portable"])
        self.live_compatible=reason is None;self.live_version=release["version"];self.live_reason=reason
        if self.live_status not in ("candidate_pending","live_committing"):self.live_status="idle"

    def _read_live_pointer(self,validate=False):
        pointer=self.dir/"current.json"
        if any(is_reparse(p) for p in (self.root,self.dir,pointer)):fail("unsafe_pointer","Указатель текущей версии перенаправлен.")
        if not pointer.exists():return None
        if not pointer.is_file() or pointer.stat().st_size>100000:fail("unsafe_pointer","Указатель текущей версии повреждён.")
        raw=pointer.read_bytes()
        if validate:self._validate_live_pointer_bytes(raw)
        return raw

    def _validate_live_pointer_bytes(self,raw):
        if raw is None:return
        try:
            doc=json.loads(raw.decode("utf-8"))
            if not isinstance(doc,dict) or type(doc.get("schema")) is not int or doc["schema"]!=1:raise ValueError()
            release=_cached_release(doc["release"]);directory=doc["directory"]
            if not release or not isinstance(directory,str) or not re.fullmatch(r"v"+re.escape(release["version"])+r"-"+release["sha256"][:12]+r"-[0-9a-f]{8}",directory):raise ValueError()
            versions=self.root/"versions";folder=versions/directory
            if any(is_reparse(p) for p in (self.root,self.dir,versions,folder)) or not folder.is_dir():raise ValueError()
            archive=self._cache_path(release);verify_asset(archive,release)
            _verify_installed_tree(archive,folder,release["version"],release["portable"],strict=release["portable"])
        except UpdateError:raise
        except Exception:fail("unsafe_pointer","Не удалось проверить предыдущую установленную версию.")

    def stage_live(self,version):
        """Verify and stage a new immutable candidate; never write current.json."""
        with self._operation("live_staging"):
            self.live_status="staging";self.live_reason=None
            with self.lock:staged=copy.deepcopy(self.staged)
            if not staged:fail("not_staged","Сначала скачайте и проверьте ZIP обновления.")
            release=self._require_new(version or staged["version"])
            if not same_asset(staged,release):fail("release_changed","Файл релиза изменился. Скачайте его повторно.")
            safe_dir(self.root);safe_dir(self.dir);versions=safe_dir(self.root/"versions")
            cache=self._cache_path(release)
            previous_pointer=self._read_live_pointer(validate=True)
            with tempfile.TemporaryDirectory(prefix=".live-",dir=versions) as temporary:
                archive=Path(temporary)/"verified.zip"
                verify_asset(cache,release);shutil.copyfile(cache,archive);verify_asset(archive,release)
                manifest,reason=live_manifest_from_archive(archive,release["version"],release["portable"])
                self.live_compatible=reason is None;self.live_version=release["version"];self.live_reason=reason
                if reason:
                    # Incompatible update remains a verified cached download.
                    self.live_status="deferred";self.status="staged"
                    return {"compatible":False,"version":release["version"],"reason":reason,"launcher":None,"manifest":manifest,"directory":None,"release":release}
                app=safe_extract(archive,Path(temporary)/"unpacked",release["version"],True)
                final=versions/f"v{release['version']}-{release['sha256'][:12]}-{uuid.uuid4().hex[:8]}"
                with self.lock:
                    if self.shutdown.is_set():fail("cancelled","Приложение завершает работу.")
                    if self._read_live_pointer()!=previous_pointer:fail("pointer_changed","Указатель версии изменился. Повторите обновление.")
                    if final.exists() or is_reparse(final):fail("unsafe_local_path","Папка новой версии уже существует.")
                    _grant_version_read(self.root,archive,app,release["version"],True,staging=True)
                    os.rename(app,final)
                # Re-verify the exact final immutable tree against official bytes
                # immediately before handing its executable to the owner.
                verify_asset(cache,release)
                launcher=_verify_installed_tree(cache,final,release["version"],True,strict=True)
                stage={"compatible":True,"version":release["version"],"reason":None,"launcher":launcher,"manifest":manifest,"directory":final.name,"release":release}
                with self.lock:
                    if self.shutdown.is_set():fail("cancelled","Приложение завершает работу.")
                    self._live_stage=stage
                    self._live_stage_record={"stage":copy.deepcopy(stage),"previous_pointer":previous_pointer}
                    self.live_status="candidate_pending";self.status="staged"
                return stage

    def _verified_live_stage(self,stage):
        if stage is not self._live_stage or self._live_stage_record is None or stage!=self._live_stage_record["stage"]:
            fail("candidate_invalid","Кандидат интерфейса не подтверждён.")
        return copy.deepcopy(self._live_stage_record)

    def verify_live_for_launch(self,stage):
        """Recheck the exact staged tree immediately before native Popen.

        Fresh version directories are immutable by application convention;
        the portable folder is not an OS security boundary against a hostile
        local process with the same user's file permissions.
        """
        with self.lock:record=self._verified_live_stage(stage)
        release=record["stage"]["release"];versions=self.root/"versions";folder=versions/record["stage"]["directory"];cache=self._cache_path(release)
        if any(is_reparse(p) for p in (self.root,self.dir,versions,folder,cache)) or folder.parent!=versions or not folder.is_dir():fail("unsafe_local_path","Папка кандидата перенаправлена.")
        if self._read_live_pointer()!=record["previous_pointer"]:fail("pointer_changed","Указатель версии изменился.")
        verify_asset(cache,release)
        launcher=_verify_installed_tree(cache,folder,release["version"],True,strict=True)
        manifest,reason=live_manifest_from_archive(cache,release["version"],True)
        if reason or manifest!=record["stage"]["manifest"] or launcher!=record["stage"]["launcher"]:fail("candidate_invalid","Кандидат интерфейса изменился.")
        with self.lock:
            self._verified_live_stage(stage)
            if self.shutdown.is_set():fail("cancelled","Приложение завершает работу.")
        return launcher

    def commit_live(self,stage,ready_check=None):
        """Owner-only commit after authenticated ready; no backend restart."""
        if not callable(ready_check):fail("candidate_not_ready","Новый интерфейс не подтвердил готовность.")
        with self._operation("live_committing"):
            with self.lock:record=self._verified_live_stage(stage)
            release=self._require_new(stage["version"])
            if not same_asset(release,stage["release"]):fail("release_changed","Официальный файл релиза изменился.")
            launcher=self.verify_live_for_launch(stage)
            pointer_data=json.dumps({"schema":1,"release":release,"directory":stage["directory"]},ensure_ascii=False).encode("utf-8")
            with self.lock:
                self._verified_live_stage(stage)
                if self.shutdown.is_set():fail("cancelled","Приложение завершает работу.")
                if self._read_live_pointer()!=record["previous_pointer"]:fail("pointer_changed","Указатель версии изменился. Повторите обновление.")
                previous={"available":copy.deepcopy(self.available),"staged":copy.deepcopy(self.staged),"history":copy.deepcopy(self.history),"ui_current":self.ui_current,"status":self.status}
                history_source=next((r.get("source") for r in reversed(self.history) if r["event"]=="downloaded" and r["version"]==release["version"]),None)
                self.history.append({"event":"installed","version":release["version"],"time":self.clock(),"source":history_source})
                self.history.append({"event":"ui_activated","version":release["version"],"time":self.clock(),"source":None})
                self.available=None;self.staged=None
                try:
                    self._save()
                    # Owner verifies the exact candidate process/lease is still
                    # authenticated and alive immediately before atomic pointer.
                    if self.shutdown.is_set() or ready_check() is not True:fail("candidate_not_ready","Новый интерфейс не подтвердил готовность.")
                    if self._read_live_pointer()!=record["previous_pointer"]:fail("pointer_changed","Указатель версии изменился.")
                    atom(self.dir/"current.json",pointer_data)
                except Exception:
                    self.available=previous["available"];self.staged=previous["staged"];self.history=previous["history"]
                    try:self._save()
                    except Exception:pass
                    raise
                self.ui_current=release["version"];self.live_status="active";self.live_compatible=True;self.live_version=release["version"];self.live_reason=None
                self.status="live_installed"
                self._live_commit={"stage":stage,"record":record,"pointer":pointer_data,"previous":previous}
                self._live_stage=None;self._live_stage_record=None
                # launch_path belongs ONLY to explicit full-restart installation.
                return launcher

    def abort_live(self,stage):
        with self.lock:
            if stage is self._live_stage:
                self._live_stage=None;self._live_stage_record=None;self.live_status="failed";self.live_reason=self.live_reason or "candidate_failed";self.status="staged" if self.staged else "error"
            elif self._live_stage is not None:fail("candidate_invalid","Кандидат интерфейса не подтверждён.")

    def rollback_live(self,stage):
        """If candidate dies before promotion, restore only the previous pointer."""
        with self.lock:
            commit=self._live_commit
            if commit is None or commit["stage"] is not stage:fail("candidate_invalid","Кандидат интерфейса не подтверждён.")
            if self._read_live_pointer()!=commit["pointer"]:fail("pointer_changed","Указатель версии изменился; откат интерфейса не подтверждён.")
            old=commit["record"]["previous_pointer"]
            self._validate_live_pointer_bytes(old)
            if old is None:(self.dir/"current.json").unlink()
            else:atom(self.dir/"current.json",old)
            previous=commit["previous"]
            self.available=previous["available"];self.staged=previous["staged"];self.history=previous["history"];self.ui_current=previous["ui_current"]
            self.live_status="failed";self.live_reason="candidate_failed";self.status="staged" if self.staged else "idle"
            self._live_commit=None
            try:self._save()
            except Exception:pass

    def finalize_live(self,stage):
        with self.lock:
            if self._live_commit is None or self._live_commit["stage"] is not stage:fail("candidate_invalid","Кандидат интерфейса не подтверждён.")
            self._live_commit=None

    def prepare_backend_restart(self,version):
        """Explicit full restart into an already committed live UI version."""
        with self._operation("installing"):
            if version!=self.ui_current or self.ui_current==self.current:fail("version_mismatch","Подготовленная версия не совпадает с текущим интерфейсом.")
            raw=self._read_live_pointer(validate=True)
            if raw is None:fail("unsafe_pointer","Подготовленная новая версия отсутствует.")
            doc=json.loads(raw.decode("utf-8"));release=_cached_release(doc["release"])
            if not release or release["version"]!=version or not release["portable"]:fail("version_mismatch","Подготовленная версия не совпадает с интерфейсом.")
            launcher=self.root/"versions"/doc["directory"]/"SmartRoute.exe"
            with self.lock:
                if self.shutdown.is_set():fail("cancelled","Приложение завершает работу.")
                if self._read_live_pointer()!=raw:fail("pointer_changed","Указатель версии изменился.")
                self.launch_path=launcher;self.status="installed"
            return launcher

    def install(self, version=None):
        """Install into a fresh version directory. Never execute it here."""
        with self._operation("installing"):
            with self.lock:staged=copy.deepcopy(self.staged)
            if not staged:fail("not_staged","Сначала скачайте и проверьте ZIP обновления.")
            release=self._require_new(version or staged["version"])
            if not same_asset(staged,release):fail("release_changed","Файл релиза изменился. Скачайте его повторно.")
            safe_dir(self.root);safe_dir(self.dir)
            versions=safe_dir(self.root/"versions")
            cache=self._cache_path(release)
            # Copy to a unique staging directory, verify the very bytes that will
            # be extracted, and do not rely on any previously extracted files.
            with tempfile.TemporaryDirectory(prefix=".install-",dir=versions) as temporary:
                candidate=Path(temporary)/"verified.zip"
                if is_reparse(cache) or not cache.is_file():fail("not_staged","Кэш ZIP отсутствует. Скачайте обновление заново.")
                if cache.stat().st_size!=release["size"]:fail("download_size","Кэш ZIP повреждён.")
                shutil.copyfile(cache,candidate)
                verify_asset(candidate,release)
                unpacked=Path(temporary)/"unpacked"
                app=safe_extract(candidate,unpacked,release["version"],release["portable"])
                final=versions/f"v{release['version']}-{release['sha256'][:12]}-{uuid.uuid4().hex[:8]}"
                with self.lock:
                    if self.shutdown.is_set():fail("cancelled","Приложение завершает работу.")
                    # Atomic same-filesystem directory move. Never overwrite an old version.
                    _grant_version_read(self.root,candidate,app,release["version"],release["portable"],staging=True)
                    os.rename(app,final)
                    history_source=next((r.get("source") for r in reversed(self.history) if r["event"]=="downloaded" and r["version"]==release["version"]),None)
                    self.history.append({"event":"installed","version":release["version"],"time":self.clock(),"source":history_source})
                    self.status="installed"
                    self._save()
                    # Stable pointer is written only after verified files are in
                    # place. Existing/older Start.cmd files and vault remain intact.
                    atom(self.dir/"current.json",json.dumps({"schema":1,"release":release,"directory":final.name},ensure_ascii=False).encode("utf-8"))
                    self.launch_path=final/("SmartRoute.exe" if release["portable"] else "Start.cmd")
                    return self.launch_path

    def tick(self):
        with self.lock:
            if self.shutdown.is_set() or self.busy or self._live_stage is not None or self._live_commit is not None or not self.settings["auto"] or self.clock()-self.started<60:return
            interval=86400 if self.last_checked is not None and self.last_success==self.last_checked else 21600
            if self.last_checked is not None and self.last_checked>=self.started and self.clock()-self.last_checked<interval:return
            if self.worker and self.worker.is_alive():return
            def run():
                try:self.check()
                except UserError:pass
            self.worker=threading.Thread(target=run,name="SmartRoute update check",daemon=True)
            self.worker.start()

    def close(self):
        # The service owns shutdown; wait briefly for automatic metadata requests.
        with self.lock:pass
        worker=self.worker
        if worker and worker is not threading.current_thread() and worker.is_alive():
            worker.join(timeout=2)
