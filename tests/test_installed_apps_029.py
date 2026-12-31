"""Synthetic registry and path tests; no actual registry/system changes."""
from __future__ import annotations

import stat
import threading
import types
import unittest
from unittest.mock import Mock, patch

import installed_apps as ia


def reg(name="Example", executable=r"C:\Apps\Example\example.exe", *, key="Example-key",
        hive="HKLM", source="uninstall", **extra):
    return {"source": source, "hive": hive, "key": key, "name": name, "executable": executable, **extra}


def scan(records, status="ok", **kw):
    return {"supported": True, "status": status,
            "apps": ia.discover_apps(records, exists=lambda path: True, environ=kw.get("environ", {}))}


class InstalledInventoryTests(unittest.TestCase):
    def test_icon_index_expand_app_path_and_stable_dedup(self):
        path = r"C:\Program Files\Example\example.exe"
        first = reg("Example Suite", r'"%ProgramFiles%\Example\example.exe",-42')
        second = reg("EXAMPLE", r"C:\program files\example\EXAMPLE.EXE", key="example.exe",
                     source="app_path", hive="HKCU")
        reflected = reg("Example Suite", path + ",0")
        callback = Mock(return_value=True)
        rows = ia.discover_apps([first, second, reflected], exists=callback,
                                environ={"PROGRAMFILES": r"C:\Program Files"})
        self.assertEqual(len(rows), 1)
        self.assertEqual(rows[0]["name"], "Example Suite")
        self.assertEqual(rows[0]["source"], "uninstall")
        self.assertEqual(rows[0]["path"].casefold(), path.casefold())
        self.assertIsNone(rows[0]["reason"])
        self.assertRegex(rows[0]["id"], r"^app-[0-9a-f]{24}$")
        swapped = ia.discover_apps([second], exists=lambda p: True, environ={})[0]
        self.assertEqual(swapped["id"], rows[0]["id"])
        self.assertTrue(all("," not in x.args[0] and "%" not in x.args[0] for x in callback.call_args_list))

    def test_distinct_executables_do_not_collapse_by_name_or_source_key(self):
        records = [reg("Same", r"C:\Apps\One\main.exe"), reg("Same",r"D:\Apps\Two\main.exe"),
                   reg("Missing",None), {"source":"invalid", "name":"Ignore"}]
        rows = ia.discover_apps(records,exists=lambda p:True,environ={})
        self.assertEqual(len(rows),2)
        self.assertEqual(len(set(r["id"] for r in rows)),2)
        self.assertEqual({r["path"] for r in rows},{r"C:\Apps\One\main.exe",r"D:\Apps\Two\main.exe"})

    def test_unsafe_inputs_never_reach_filesystem_probe(self):
        unsafe = [
            r"\\server\share\app.exe", r"\\?\C:\Apps\a.exe", r"\\.\C:\Apps\a.exe",
            r"C:relative.exe", r"\Apps\run.exe", r"relative.exe", r"C:\Apps\..\thing.exe",
            r"C:\Apps\.\thing.exe", r"C:\Apps\\thing.exe", r"C:\Apps\trail.\thing.exe",
            r"C:\Apps\thing.exe:stream.exe", r"C:\Apps\NUL.exe", r"C:\Apps\COM1.exe",
            r"C:\PROGRA~1\sample.exe", r"C:\Apps\bad,group.exe",
            "C:\\Apps\\evil\r\n.exe", "C:\\Apps\\evil\x00.exe", "C:\\Apps\\evil\u202e.exe",
            r'"C:\Apps\thing.exe" --arg', r"C:\Apps\thing.exe,0,REJECT",
            r"C:\Apps\thing.exe -flag", r"%UNKNOWN%\thing.exe", r"C:\Apps\thing.dll",
            r"C:\Apps\thing?.exe", r"C:\Apps\thing|bad.exe", r"C:\Apps\thing.exe"+"\\",
        ]
        check = Mock(return_value=True)
        records = [reg("Fixture",path,key="bad-"+str(i)) for i,path in enumerate(unsafe)]
        rows = ia.discover_apps(records,exists=check,environ={})
        self.assertEqual(len(rows),len(unsafe))
        self.assertTrue(all(r["path"] is None for r in rows))
        self.assertTrue(all(r["reason"] == "unsafe_executable" for r in rows))
        check.assert_not_called()

    def test_installer_and_system_exes_denied_before_probe(self):
        paths = [
            r"C:\Apps\unins000.exe", r"C:\Apps\foo-uninstall.exe", r"D:\Apps\Setup_x64.exe",
            r"C:\Apps\installer.exe", r"C:\Apps\Update.exe", r"C:\Apps\msiexec.exe",
            r"C:\Apps\cmd.exe", r"C:\Windows\system32\ordinary.exe",
            r"D:\WinNT\some.exe", r"E:\CustomWin\System32\program.exe",
        ]
        check = Mock(return_value=True)
        rows = ia.discover_apps([reg("Blocked",p,key=str(i)) for i,p in enumerate(paths)],
                                exists=check,environ={"SystemRoot":r"E:\CustomWin"})
        self.assertEqual(len(rows),len(paths))
        self.assertTrue(all(r["reason"]=="installer_or_host" and r["path"] is None for r in rows))
        check.assert_not_called()

    def test_stale_and_unresolved_entries_and_never_uninstall_command(self):
        probe = Mock(return_value=False)
        rows = ia.discover_apps([
            reg("Stale",r"C:\Apps\missing.exe",key="stale",UninstallString=r"C:\Apps\run.exe"),
            reg("Unresolved",None,key="unresolved",UninstallString=r"C:\Apps\run.exe"),
            reg("Hidden",r"C:\Apps\secret.exe",key="hidden",hidden=True),
            reg("Ignore",r"C:\Apps\x.exe",key="bad-hive",hive="REMOTE"),
            reg(" ",r"C:\Apps\x.exe",key="no-name"),
            reg(None,r"C:\Apps\a.exe",source="app_path",key="not-exe.dll"),
        ],exists=probe,environ={})
        self.assertEqual([(r["name"],r["reason"],r["path"]) for r in rows],
                         [("Stale","missing_executable",None),("Unresolved","no_executable",None)])
        probe.assert_called_once_with(r"C:\Apps\missing.exe")
        self.assertNotIn("run.exe",str(rows))

    def test_sanitized_registry_label_and_path_recheck(self):
        good=r"C:\Apps\Example\example.exe"
        row=ia.discover_apps([reg("A\x00\r\n<fake>\u202e Test",good)],exists=lambda p:True,environ={})[0]
        self.assertEqual(row["name"],"A fake Test")
        self.assertEqual(ia.safe_executable_path(row["path"],exists=lambda p:True),good)
        self.assertIsNone(ia.safe_executable_path(row["path"],exists=lambda p:False))
        for bad in [good+",0", '"'+good+'"',good.replace("\\","/"),r"c:\Apps\Example\example.exe",
                    r"C:\Apps\.,group.exe"]:
            self.assertIsNone(ia.safe_executable_path(bad,exists=lambda p:True))
        self.assertIsNone(ia.safe_executable_path(r"C:\Windows\System32\notepad.exe",exists=lambda p:True))

    def test_baseline_then_new_ids_and_persistence(self):
        a,b,c=[reg(letter,fr"C:\Apps\{letter}\main.exe",key=letter) for letter in "ABC"]
        incomplete=ia.merge_inventory(None,scan([a],status="partial"))
        self.assertFalse(incomplete["baseline"])
        self.assertFalse(incomplete["apps"][0]["new"])
        base=ia.merge_inventory(incomplete,scan([a,b]))
        self.assertTrue(base["baseline"])
        self.assertEqual(len(base["known"]),2)
        self.assertEqual(base["new_ids"],[])
        more=ia.merge_inventory(base,scan([a,b,c]))
        new=[r for r in more["apps"] if r["new"]]
        self.assertEqual([r["name"] for r in new],["C"])
        self.assertEqual(len(more["new_ids"]),1)
        failed=ia.merge_inventory(more,{"supported":True,"status":"unavailable","apps":[]})
        self.assertEqual(failed["known"],more["known"])
        self.assertEqual(failed["new_ids"],more["new_ids"])
        partial=ia.merge_inventory(failed,scan([c],status="partial"))
        self.assertEqual(partial["known"],more["known"])
        self.assertTrue(partial["apps"][0]["new"])
        acknowledged={**partial,"new_ids":[]}
        again=ia.merge_inventory(acknowledged,scan([a,b,c]))
        self.assertFalse(any(r["new"] for r in again["apps"]))

    def test_partial_scan_does_not_mark_unresolved_as_new(self):
        base=ia.merge_inventory(None,scan([reg()]))
        records=[reg("Unresolved",None,key="unknown"),reg("New",r"D:\Apps\New\new.exe",key="new")]
        partial=ia.merge_inventory(base,scan(records,status="partial"))
        self.assertEqual([r["name"] for r in partial["apps"] if r["new"]],["New"])
        complete=ia.merge_inventory(partial,scan(records))
        self.assertEqual({r["name"] for r in complete["apps"] if r["new"]},{"New","Unresolved"})
        called=[]
        def stop():return bool(called)
        def exists(path):called.append(path);return True
        rows=ia.discover_apps([reg(),reg("Next",r"D:\Apps\Next\next.exe",key="next")],
                             exists=exists,environ={},stop=stop)
        self.assertEqual(len(rows),1)
        self.assertEqual(len(called),1)

    def test_untrusted_inventory_row_never_promotes_injected_path(self):
        raw = scan([reg()])
        actual = raw["apps"][0]
        raw["apps"]=[{**actual,"path":r"C:\Elsewhere\other.exe"}, {**actual,"id":"invalid"}]
        clean=ia.merge_inventory(None,raw)
        self.assertEqual(len(clean["apps"]),1)
        self.assertIsNone(clean["apps"][0]["path"])
        self.assertEqual(clean["apps"][0]["reason"],"no_executable")

    def test_record_and_label_bounds(self):
        with patch.object(ia,"MAX_RECORDS",3),patch.object(ia,"MAX_APPS",2):
            rows=ia.discover_apps([reg("A"*999,fr"C:\Apps\{i}\app.exe",key=str(i)) for i in range(10)],
                                  exists=lambda p:True,environ={})
        self.assertEqual(len(rows),2)
        self.assertTrue(all(len(r["name"])<=ia.MAX_LABEL for r in rows))


class NativePathMockTests(unittest.TestCase):
    def test_no_remote_drive_reparse_or_hardlink(self):
        # ctypes and os.lstat are synthetic. Never read a Windows filesystem.
        import ctypes
        fake=types.SimpleNamespace(kernel32=types.SimpleNamespace(GetDriveTypeW=Mock(return_value=4)))
        directory=types.SimpleNamespace(st_mode=stat.S_IFDIR,st_file_attributes=0,st_nlink=1)
        regular=types.SimpleNamespace(st_mode=stat.S_IFREG,st_file_attributes=0,st_nlink=1)
        junction=types.SimpleNamespace(st_mode=stat.S_IFDIR,st_file_attributes=0x400,st_nlink=1)
        hardlink=types.SimpleNamespace(st_mode=stat.S_IFREG,st_file_attributes=0,st_nlink=2)
        path=r"C:\Apps\app.exe"
        with patch.object(ia.os,"name","nt"),patch.object(ctypes,"windll",fake,create=True),patch.object(ia.os,"lstat") as lst:
            self.assertFalse(ia._local_regular_exe(path))
            lst.assert_not_called()
            fake.kernel32.GetDriveTypeW.return_value=3
            lst.side_effect=[directory,junction]
            self.assertFalse(ia._local_regular_exe(path))
            self.assertEqual(lst.call_count,2)
            lst.side_effect=[directory,directory,hardlink]
            self.assertFalse(ia._local_regular_exe(path))
            lst.side_effect=[directory,directory,regular]
            self.assertTrue(ia._local_regular_exe(path))


class RegistryTests(unittest.TestCase):
    def test_read_only_keys_bounds_cancel_and_no_command_string_reads(self):
        class Key:
            def __init__(self, name, data, subkeys=None):
                self.name=name;self.data=data;self.subkeys=subkeys or []
            def __enter__(self):return self
            def __exit__(self,*args):pass
        class FakeRegistry:
            HKEY_CURRENT_USER=1;HKEY_LOCAL_MACHINE=2;KEY_READ=4
            KEY_WOW64_64KEY=0x100;KEY_WOW64_32KEY=0x200
            REG_SZ=1;REG_EXPAND_SZ=2;REG_DWORD=4
            def __init__(self):
                self.queries=[];self.opens=[]
                self.entry=Key("Case",{"DisplayName":("Example",1),"DisplayIcon":(r"C:\Apps\example.exe",1),
                                        "UninstallString":(r"C:\Apps\uninstall.exe",1)})
                self.alias=Key("example.exe",{None:(r"C:\Apps\example.exe",1)})
                self.uninstall=Key("Uninstall",{},["Case"])
                self.app_paths=Key("App Paths",{},["example.exe"])
            def OpenKey(self,root,key,reserved,access):
                self.opens.append((root,key,reserved,access))
                if access & ~(self.KEY_READ|self.KEY_WOW64_64KEY|self.KEY_WOW64_32KEY) or reserved != 0:
                    raise AssertionError("write flags")
                if root in (1,2):
                    if root==1:
                        raise FileNotFoundError()
                    return self.uninstall if key.endswith("\\Uninstall") else self.app_paths
                return self.entry if key=="Case" else self.alias
            def EnumKey(self,key,index):
                if index>=len(key.subkeys):
                    exc=OSError();exc.winerror=259;raise exc
                return key.subkeys[index]
            def QueryValueEx(self,key,name):
                self.queries.append(name)
                if name not in key.data:raise FileNotFoundError()
                return key.data[name]
        fake=FakeRegistry()
        rows,status=ia._registry_observations(fake)
        self.assertEqual(status,"ok")
        self.assertEqual(len(rows),4)
        self.assertNotIn("UninstallString",fake.queries)
        self.assertEqual(set(fake.queries),{"DisplayName","DisplayIcon","SystemComponent",None})
        self.assertEqual(len(ia.discover_apps(rows,exists=lambda p:True,environ={})),1)
        cancel=threading.Event();cancel.set()
        self.assertEqual(ia._registry_observations(fake,cancel=cancel),([],"partial"))

    @unittest.skipIf(ia.os.name=="nt","non-Windows guard only")
    def test_non_windows_scan_unavailable(self):
        self.assertEqual(ia.scan_installed_apps(),{"supported":False,"status":"unavailable","apps":[]})


if __name__ == "__main__":
    unittest.main()
