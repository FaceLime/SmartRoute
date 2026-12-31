"""Session owner for the frozen portable desktop.

The existing Service remains the single owner of cores, Jobs, store, network
snapshot and scheduler. UI children are replaceable leases, not network owners.
"""
from __future__ import annotations

import copy
from pathlib import Path
import threading
import time

from app import UserError
from session_ipc import (IPCError, PROTOCOL, OWNER_API, MAX_REQUEST, VERSION_RE,
                         read_frame, write_frame, spawn_child)


class Lease:
    def __init__(self, proc, identity, owner_identity, owner_handle, version, candidate, test=False):
        self.proc = proc
        self.identity = identity
        self.owner_identity = owner_identity
        self.owner_handle = owner_handle
        self.version = version
        self.role = "candidate" if candidate else "active"
        self.test = bool(test)
        self.hello = False
        self.state_seen = False
        self.ready = threading.Event()
        self.failed = threading.Event()
        self.retired_at = None
        self.thread = None

    def alive(self):
        try:return self.proc.poll() is None and not self.failed.is_set()
        except Exception:return False

    def retire(self):
        self.role = "retired"
        if self.retired_at is None:self.retired_at = time.monotonic()

    def terminate(self):
        # This is only the exact child Popen/process HANDLE created by owner.
        try:
            if self.proc.poll() is None:self.proc.terminate()
        except Exception:pass
        try:self.proc.wait(timeout=2)
        except Exception:pass
        # Do not wait on a potentially blocked buffered Python stream lock.
        # Popen uses unbuffered pipes; process exit closes the peer ends first.
        for stream in (self.proc.stdin, self.proc.stdout):
            try:stream.close()
            except Exception:pass


class SessionOwner:
    START_TIMEOUT = 45
    RETIRE_TIMEOUT = 6

    def __init__(self, service, owner_version, *, spawn=spawn_child, test=False):
        self.service = service
        self.owner_version = owner_version
        self.spawn = spawn
        self.test = bool(test)
        self.guard = threading.RLock()
        self.active = None
        self.candidate = None
        self.leases = []
        self.transition = False
        self.closing = False

    def _launch(self, path, version, candidate=False, source=False):
        if not VERSION_RE.fullmatch(version):
            raise IPCError("Недопустимая версия интерфейса.")
        values = self.spawn(path, test=self.test, source=source)
        lease = Lease(*values, version, candidate, self.test)
        with self.guard:
            if self.closing or self.service.shutdown.is_set():
                lease.terminate()
                raise IPCError("SmartRoute завершает работу.")
            if candidate:
                if self.candidate is not None:
                    lease.terminate()
                    raise IPCError("Обновление уже выполняется.")
                self.candidate = lease
            else:
                if self.active is not None:
                    lease.terminate()
                    raise IPCError("Интерфейс уже запущен.")
                self.active = lease
            self.leases.append(lease)
            lease.thread = threading.Thread(target=self._serve, args=(lease,), name="SmartRoute private UI", daemon=True)
            lease.thread.start()
        return lease

    def start(self, executable, *, source=False):
        self.service.ui_version = self.owner_version
        self.service.live_update_request = self.live_update
        return self._launch(executable, self.owner_version, source=source)

    def _state(self, lease):
        if self.test:
            # The packaged IPC self-test cannot read or change real Service data.
            return {"probe":"isolated","ui_version":lease.version,"backend_version":self.owner_version,
                    "ui_candidate":lease.role == "candidate"}
        value = self.service.state()
        value["ui_version"] = lease.version
        value["backend_version"] = self.owner_version
        value["owner_version"] = self.owner_version
        value["ui_candidate"] = lease.role == "candidate"
        value["ui_role"] = lease.role
        detail = dict(value.get("live_ui") or {})
        detail.update(supported=True, role=lease.role,
                      backend_restart_required=lease.version != self.owner_version)
        value["live_ui"] = detail
        return value

    def _dispatch(self, lease, op, data):
        if not isinstance(data, dict):
            raise IPCError("Недопустимое сообщение.")
        if op == "hello":
            if lease.hello or set(data) != {"protocol","owner_api","version","test"} or type(data["test"]) is not bool or data["test"] != lease.test:
                raise IPCError("Недопустимое начало сеанса.")
            if type(data["protocol"]) is not int or data["protocol"] != PROTOCOL or type(data["owner_api"]) is not int or data["owner_api"] != OWNER_API or data["version"] != lease.version:
                raise IPCError("Версия интерфейса несовместима с владельцем сеанса.")
            lease.hello = True
            return {
                "protocol":PROTOCOL,"owner_api":OWNER_API,"owner_version":self.owner_version,
                "owner_handle":lease.owner_handle,"owner_pid":lease.owner_identity["pid"],
                "owner_created":lease.owner_identity["created"],"candidate":lease.role=="candidate"
            }, False
        if not lease.hello:
            raise IPCError("Сеанс не подтверждён.")
        with self.guard:
            role = lease.role
            closing = self.closing or self.service.shutdown.is_set()
        if op == "control" and not data:
            return {"retire":role=="retired" or closing, "candidate":role=="candidate",
                    "request_close":self.test and role=="active" and getattr(self.service,"close_fixture",False) is True}, False
        if role == "retired" or closing:
            raise UserError("Интерфейс завершает работу.")
        if op == "state" and not data:
            value = self._state(lease)
            lease.state_seen = True
            return value, False
        if op == "ready" and set(data) == {"ready"} and data["ready"] is True and lease.state_seen:
            lease.ready.set()
            return {"accepted":True}, False
        if op == "close" and not data:
            # Retiring/candidate windows cannot stop the live owner.
            with self.guard:
                if lease is self.active and lease.role == "active":
                    return {"accepted":True}, True
                lease.failed.set()
            return {"accepted":True}, False
        if self.test:
            raise IPCError("Тестовый канал принимает только контрольные команды.")
        if role != "active" or lease is not self.active:
            raise UserError("Дождитесь подтверждения обновления.")
        if op == "diagnostics" and not data:
            return self.service.diagnostics(), False
        if op != "action" or not isinstance(data.get("action"), str) or len(data["action"]) > 64:
            raise UserError("Недопустимая операция.")
        action = data["action"]
        def check_active():
            if lease is not self.active or lease.role != "active" or self.closing or self.service.shutdown.is_set():
                raise UserError("Интерфейс завершает работу.")
            if self.transition:
                raise UserError("Дождитесь окончания обновления.")
        if action == "update_install":
            # The only thread serving this lease invokes the live callback
            # synchronously (no other frame can enter from it). Do not hold
            # the owner mutex while waiting for candidate READY on its own
            # pipe. Candidate mutations are independently forbidden below.
            with self.guard:check_active()
            self.service.action(action,data)
            return {"ok":True},bool(self.service.updater.launch_path)
        # All other actions serialize the final lease check with dispatch.
        with self.guard:
            check_active()
            if action == "exit":
                # Same checked stop as legacy HTTP before acknowledging UI Exit.
                if self.service._tun_before is not None:
                    self.service.cancel_check.set()
                    with self.service.guard:
                        if not self.service._stop_owned():
                            raise UserError("TUN остановлен, но восстановление сети не подтверждено. Проверьте Windows.")
                return {"ok":True},True
            self.service.action(action,data)
            return {"ok":True},False

    def _serve(self, lease):
        seq = 0
        try:
            while lease.alive():
                request = read_frame(lease.proc.stdout, MAX_REQUEST)
                if set(request) != {"seq","op","data"} or type(request["seq"]) is not int or request["seq"] != seq+1 or not isinstance(request["op"],str):
                    raise IPCError("Нарушен протокол сеанса.")
                seq = request["seq"]
                terminate_owner = False
                try:
                    result, terminate_owner = self._dispatch(lease,request["op"],request["data"])
                    reply = {"seq":seq,"ok":True,"data":result}
                except UserError as exc:
                    reply = {"seq":seq,"ok":False,"error":str(exc)[:600]}
                except IPCError:
                    raise
                except Exception:
                    reply = {"seq":seq,"ok":False,"error":"Операция SmartRoute не выполнена; секреты не записаны."}
                write_frame(lease.proc.stdin, reply)
                if terminate_owner:
                    self.service.shutdown.set()
                    return
        except Exception:
            pass
        finally:
            lease.failed.set()

    def _wait_ready(self, lease, old=None):
        deadline = time.monotonic()+self.START_TIMEOUT
        while time.monotonic()<deadline:
            if self.service.shutdown.is_set() or not lease.alive() or old is not None and not old.alive():
                return False
            if lease.ready.wait(.05):
                return lease.alive() and (old is None or old.alive()) and not self.service.shutdown.is_set()
        return False

    def live_update(self, version):
        """Called only by validated Service update action, without its guard held."""
        with self.guard:
            old = self.active
            if self.closing or self.transition or not old or not old.alive() or self.service.shutdown.is_set():
                raise UserError("Нельзя начать замену интерфейса.")
            self.transition = True
        stage = None
        lease = None
        promoted = False
        try:
            stage = self.service.updater.stage_live(version)
            if not stage["compatible"]:
                self.service.live_ui_status = "deferred"
                return "Обновление скачано и проверено, но несовместимо с запущенным владельцем сеанса. Подключение не менялось. Полная установка после штатной остановки."
            launcher = stage["launcher"]
            if not isinstance(launcher, Path) or launcher.name.casefold() != "smartroute.exe":
                raise UserError("Не подтверждён исполняемый файл нового интерфейса.")
            self.service.live_ui_status = "candidate_pending"
            verified=self.service.updater.verify_live_for_launch(stage)
            if verified != launcher:raise UserError("Не подтверждён путь нового интерфейса.")
            lease = self._launch(verified, stage["version"], candidate=True)
            if not self._wait_ready(lease, old):
                raise UserError("Новый интерфейс не подтвердил готовность. Старое подключение не менялось.")
            # Old and new owner interactions are serialized across this commit.
            with self.guard:
                if self.closing or self.service.shutdown.is_set() or self.active is not old or not old.alive() or not lease.alive():
                    raise UserError("Замена интерфейса отменена. Подключение не менялось.")
                def still_ready():
                    return (self.active is old and self.candidate is lease and lease.ready.is_set() and old.alive() and lease.alive() and not self.closing and not self.service.shutdown.is_set())
                committed = self.service.updater.commit_live(stage, still_ready)
                if committed != launcher:
                    raise UserError("Не удалось подтвердить новую версию интерфейса.")
                # If the UI died while the disk pointer was committed, undo it.
                if not old.alive() or not lease.alive():
                    rollback = getattr(self.service.updater, "rollback_live", None)
                    if rollback:
                        try:rollback(stage)
                        except Exception:self.service.shutdown.set();raise
                    else:
                        # If rollback is impossible, stop rather than claim a
                        # successful active handoff. Data plane has not changed.
                        self.service.shutdown.set()
                    raise UserError("Новый интерфейс завершился до переключения.")
                old.retire()
                lease.role = "active"
                self.active = lease
                self.candidate = None
                self.service.ui_version = lease.version
                self.service.live_ui_status = "updated"
                promoted = True
                # Finalize only discards an in-memory rollback ticket. A
                # diagnostic failure must not undo/ misreport committed UI.
                try:self.service.updater.finalize_live(stage)
                except Exception:pass
            return ("Интерфейс обновлён до "+lease.version+". Сетевые ядра и владелец сеанса не перезапускались; "
                    "полная версия владельца будет применена после штатного завершения.")
        except Exception:
            self.service.live_ui_status = "failed"
            raise
        finally:
            if stage is not None and not promoted:
                try:self.service.updater.abort_live(stage)
                except Exception:pass
            if lease is not None and not promoted:
                with self.guard:
                    lease.retire()
                    if self.candidate is lease:self.candidate=None
                lease.terminate()
            with self.guard:self.transition=False

    def run(self):
        lease = self.active
        try:
            if not lease or not self._wait_ready(lease):
                self.service.shutdown.set()
                raise IPCError("Окно SmartRoute не подтвердило готовность.")
            while not self.service.shutdown.wait(.1):
                with self.guard:
                    if self.active is None or not self.active.alive():
                        # No implicit adoption of a candidate when current UI dies.
                        self.service.shutdown.set()
                        break
                    retirees = [x for x in self.leases if x.role=="retired" and x.retired_at is not None and
                                time.monotonic()-x.retired_at>self.RETIRE_TIMEOUT]
                for retired in retirees:
                    retired.terminate()
                    with self.guard:
                        if retired in self.leases and (not retired.thread or not retired.thread.is_alive()):self.leases.remove(retired)
        finally:
            self.close()

    def close(self):
        # This only closes UI children. LocalRuntime.close always stops Service
        # and verifies network restoration with its original in-memory snapshot.
        with self.guard:
            if self.closing:return
            self.closing=True
            self.service.shutdown.set()
            leases=list(self.leases)
            for lease in leases:lease.retire()
        deadline = time.monotonic()+2
        while time.monotonic()<deadline and any(x.alive() for x in leases):
            time.sleep(.05)
        for lease in leases:lease.terminate()

    def join_workers(self, timeout=20):
        """Owner holds data lock until in-flight UI actions stop writing.

        Call after Service.close, which first stops the owned network. This
        covers the synchronous updater action running on a private pipe thread
        rather than Service.worker. Never wait on ourselves.
        """
        with self.guard:threads=[x.thread for x in self.leases if x.thread]
        deadline=time.monotonic()+max(0,float(timeout))
        for thread in threads:
            if thread is threading.current_thread():continue
            if thread.is_alive():thread.join(max(0,deadline-time.monotonic()))
        return all(t is threading.current_thread() or not t.is_alive() for t in threads)
