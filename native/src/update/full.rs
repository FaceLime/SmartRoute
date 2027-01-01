//! Strict, same-user full portable update. Only exact published package files
//! are eligible; the data/ directory is never a transaction target.
use super::*;
use std::fs::{self, File, OpenOptions};
use std::io::{Cursor, Write};
use crate::vault::Vault;

pub const ROOT_EXE: &str = "SmartRoute.exe";
pub const HELPER_EXE: &str = "SmartRoute-Update-Helper.exe";
const PREFIX: &str = "sr-full-update-";
const MAX_TOTAL: usize = MAX_BINARY + 3 * 1024 * 1024;
const FILES: [(&str, &str, usize); 5] = [
    ("README.txt", "readme", 128 * 1024),
    ("SHA256SUMS.txt", "sums", 256),
    ("LICENSES/Slint-GPL-3.0-only.txt", "gpl", 1024 * 1024),
    ("LICENSES/Slint-Royalty-free-2.0.md", "royalty", 1024 * 1024),
    (ROOT_EXE, "exe", MAX_BINARY),
];
fn valid_stage_name(name: &str) -> bool {
    name.strip_prefix(PREFIX).is_some_and(|s| s.len() == 32 && s.bytes().all(|c| c.is_ascii_hexdigit()))
}
pub fn stage_root(helper: &Path) -> Result<PathBuf> {
    if helper.file_name().and_then(|s| s.to_str()) != Some(HELPER_EXE) {
        return Err(Error::Insecure);
    }
    let stage = helper.parent().ok_or(Error::Invalid)?;
    if !stage.file_name().and_then(|s| s.to_str()).is_some_and(valid_stage_name) {
        return Err(Error::Insecure);
    }
    let root = stage.parent().ok_or(Error::Invalid)?.to_owned();
    let _locked = DirectoryLock::open(stage)?;
    let own = bounded_read(safe_fs::lock_file(helper)?, MAX_BINARY)?;
    let original = bounded_read(safe_fs::lock_file(&root.join(ROOT_EXE))?, MAX_BINARY)?;
    if digest(&own) != digest(&original) || !pe_gui(&own, architecture()?) { return Err(Error::Insecure); }
    Ok(root)
}
/// Check without performing any network or recovery operations.
pub fn no_recovery_marker(data: &Path) -> bool {
    fs::symlink_metadata(data.join("tun-recovery.json"))
        .is_err_and(|e| e.kind() == std::io::ErrorKind::NotFound)
}
/// Local trusted helper is a copy of the running executable, never supplied by
/// the archive. Keep the executable locked until the process has started.
pub struct LocalHelper {
    path: PathBuf,
    _dir: DirectoryLock,
    _locked: File,
}
impl LocalHelper {
    pub fn path(&self) -> &Path { &self.path }
}
pub fn create_helper(exe: &Path) -> Result<LocalHelper> {
    if !cfg!(windows) { return Err(Error::Platform); }
    if exe.file_name().and_then(|s| s.to_str()) != Some(ROOT_EXE) { return Err(Error::Insecure); }
    let root = DirectoryLock::open(exe.parent().ok_or(Error::Invalid)?)?;
    let bytes = bounded_read(safe_fs::lock_file(exe)?, MAX_BINARY)?;
    if !pe_gui(&bytes, architecture()?) { return Err(Error::Insecure); }
    let stage = root.path.join(format!("{PREFIX}{}", uuid::Uuid::new_v4().simple()));
    if !crate::elevation::create_private(&stage)? { return Err(Error::Conflict); }
    let dir = DirectoryLock::open(&stage)?;
    let path = safe_fs::atomic_replace(&dir, HELPER_EXE, &bytes)?;
    let locked = safe_fs::lock_file(&path)?;
    if digest(&bounded_read(&locked, MAX_BINARY)?) != digest(&bytes) { return Err(Error::Insecure); }
    Ok(LocalHelper { path, _dir: dir, _locked: locked })
}
fn verify_zip(raw: &[u8], arch: &str) -> Result<Vec<Vec<u8>>> {
    if raw.is_empty() || raw.len() > MAX_BINARY { return Err(Error::Limit); }
    let mut zip = zip::ZipArchive::new(Cursor::new(raw)).map_err(|_| Error::Invalid)?;
    if zip.len() != FILES.len() { return Err(Error::Invalid); }
    let mut values: Vec<Option<Vec<u8>>> = vec![None; FILES.len()];
    let mut total = 0usize;
    let mut wrapped:Option<bool>=None;
    for i in 0..zip.len() {
        let f = zip.by_index(i).map_err(|_| Error::Invalid)?;
        // Current releases publish the tested CI archive verbatim (root
        // entries); older preview packagers used one fixed wrapper directory.
        // Accept either complete allowlist, never a mixture.
        let raw=f.name_raw();
        let (relative,is_wrapped)=raw.strip_prefix(b"SmartRoute-Rust/").map_or((raw,false),|n|(n,true));
        if wrapped.is_some_and(|w|w!=is_wrapped){return Err(Error::Insecure)}
        wrapped=Some(is_wrapped);
        let idx=FILES.iter().position(|(name,_,_)|relative==name.as_bytes()).ok_or(Error::Insecure)?;
        let cap = FILES[idx].2;
        if values[idx].is_some() || !f.is_file() || f.enclosed_name().is_none()
            || f.unix_mode().is_some_and(|m| !matches!(m & 0xf000, 0 | 0x8000))
            || f.size() == 0 || f.size() > cap as u64 { return Err(Error::Insecure); }
        total = total.checked_add(f.size() as usize).ok_or(Error::Limit)?;
        if total > MAX_TOTAL { return Err(Error::Limit); }
        let size = f.size();
        let data = bounded_read(f, cap)?;
        if data.len() as u64 != size { return Err(Error::Insecure); }
        values[idx] = Some(data);
    }
    let files: Vec<Vec<u8>> = values.into_iter().collect::<Option<_>>().ok_or(Error::Invalid)?;
    let exe = &files[4];
    if !pe_gui(exe, arch) { return Err(Error::Insecure); }
    let sums = std::str::from_utf8(&files[1]).map_err(|_| Error::Invalid)?;
    if sums.trim_end_matches(['\r','\n']) != format!("{}  {ROOT_EXE}", digest(exe)) {
        return Err(Error::Insecure);
    }
    for i in [0,2,3] {
        std::str::from_utf8(&files[i]).map_err(|_| Error::Invalid)?;
    }
    Ok(files)
}
fn verify_package(raw: &[u8], size: u64, sha: &str, arch: &str) -> Result<Vec<Vec<u8>>> {
    if !hex_digest(sha) || raw.len() as u64 != size || digest(raw) != sha { return Err(Error::Insecure); }
    verify_zip(raw, arch)
}
/// Download only an independently re-discovered official offer. The selected
/// version and SHA bind the exact release the user confirmed; no caller URL.
pub fn prepare(stage: &Path, current: Version, expected: Version, selected_sha: &str) -> Result<PreparedPackage> {
    if expected <= current || !hex_digest(selected_sha) { return Err(Error::Conflict); }
    let offer = discover_preview()?.filter(|o| o.version == expected && o.sha == selected_sha).ok_or(Error::Conflict)?;
    let arch = architecture()?;
    let url = format!("https://github.com/{REPO}/releases/download/{}/{}", preview_tag(expected), preview_zip_name(expected, arch));
    let r = client(None, false)?.get(url).send().map_err(|_| Error::Io)?;
    if !r.status().is_success() { return Err(Error::Io); }
    if r.content_length().is_some_and(|n| n != offer.size) { return Err(Error::Insecure); }
    let bytes = bounded_read(r, offer.size as usize)?;
    let files = verify_package(&bytes, offer.size, &offer.sha, arch)?;
    write_stage(stage, &files)
}
pub struct PreparedPackage { _dir: DirectoryLock, files: Vec<(String, Option<File>)> }
fn write_stage(stage: &Path, files: &[Vec<u8>]) -> Result<PreparedPackage> {
    let dir = DirectoryLock::open(stage)?;
    if files.len()!=FILES.len(){return Err(Error::Invalid)}
    let mut verified=vec![];
    for ((_,id,_), data) in FILES.iter().zip(files) {
        // Fresh private directory; reject leftover files rather than overwrite.
        let name = format!("new-{id}");
        let mut f = OpenOptions::new().write(true).create_new(true).open(dir.path.join(name)).map_err(|_|Error::Access)?;
        f.write_all(data).and_then(|_|f.sync_all()).map_err(|_|Error::Io)?;
        drop(f);
        let locked=safe_fs::lock_file(&dir.path.join(format!("new-{id}")))?;
        let sha=digest(data);
        if digest(&bounded_read(&locked,MAX_BINARY)?)!=sha{return Err(Error::Insecure)}
        verified.push((sha,Some(locked)));
    }
    Ok(PreparedPackage{_dir:dir,files:verified})
}
#[cfg(windows)]
fn replace(dst: &Path, src: &Path, backup: Option<&Path>) -> Result<()> {
    use std::{os::windows::ffi::OsStrExt, ptr};
    #[link(name="kernel32")]
    unsafe extern "system" {
        fn ReplaceFileW(dst: *const u16, src: *const u16, backup: *const u16, flags:u32, exclude:*mut core::ffi::c_void, reserved:*mut core::ffi::c_void) -> i32;
    }
    let w=|p:&Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    let dst=w(dst); let src=w(src); let backup=backup.map(w);
    // Never ignore ACL merge errors: keep old DACL/attributes or fail.
    if unsafe { ReplaceFileW(dst.as_ptr(),src.as_ptr(),backup.as_ref().map_or(ptr::null(),|v|v.as_ptr()),0,ptr::null_mut(),ptr::null_mut()) } == 0 { Err(Error::Access) } else { Ok(()) }
}
#[cfg(not(windows))]
fn replace(_: &Path,_: &Path,_:Option<&Path>) -> Result<()> { Err(Error::Platform) }
#[cfg(windows)]
fn move_new(src: &Path, dst: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    #[link(name="kernel32")]
    unsafe extern "system" { fn MoveFileExW(a:*const u16,b:*const u16,flags:u32)->i32; }
    let w=|p:&Path| p.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    if unsafe { MoveFileExW(w(src).as_ptr(),w(dst).as_ptr(),8) }==0 {Err(Error::Access)}else{Ok(())}
}
#[cfg(not(windows))]
fn move_new(_: &Path,_: &Path)->Result<()> { Err(Error::Platform) }
fn file_digest(path: &Path, cap:usize) -> Result<String> {
    Ok(digest(&bounded_read(safe_fs::lock_file(path)?,cap)?))
}
fn optional_digest(path: &Path, cap:usize)->Result<Option<String>> {
    match safe_fs::plain_file(path) {
        Ok(_) => file_digest(path, cap).map(Some),
        Err(Error::Missing)=>Ok(None),
        Err(e)=>Err(e),
    }
}
/// For regular files, ignore only the OS-generated AUTO_INHERITED (AI)
/// control annotation in the DACL header. ACEs (including inherited flags),
/// ordering, masks, trustees, and protected/unprotected state must all match.
/// Microsoft SECURITY_DESCRIPTOR_CONTROL: SE_DACL_AUTO_INHERITED indicates
/// automatic inheritance processing for child objects; files have no children.
pub fn file_dacl_equivalent(a:&str,b:&str)->bool{
    fn normalized(s:&str)->Option<String>{
        let s=s.strip_prefix("D:")?;
        let (mut flags,aces)=s.find('(').map_or((s,""),|i|s.split_at(i));
        let mut out=String::from("D:");
        while !flags.is_empty(){
            if let Some(rest)=flags.strip_prefix("AI"){flags=rest;}
            else if let Some(rest)=flags.strip_prefix("AR"){out.push_str("AR");flags=rest;}
            else if let Some(rest)=flags.strip_prefix('P'){out.push('P');flags=rest;}
            else{return None}
        }
        out.push_str(aces);
        Some(out)
    }
    a==b || normalized(a).zip(normalized(b)).is_some_and(|(x,y)|x==y)
}
// ReplaceFileW preserves DACLs by contract, but a private staging file
// can have different inheritance control flags. Snapshot and check the exact
// original DACL. Restore only that same DACL if Windows normalized it, using
// a verified non-reparse file handle; never grant any additional permissions.
#[cfg(windows)]
mod acl {
    use super::*;
    use std::{ffi::c_void,os::windows::{fs::{MetadataExt,OpenOptionsExt},io::AsRawHandle},ptr};
    const DACL:u32=4;
    const PROTECTED:u32=0x80000000;
    const UNPROTECTED:u32=0x20000000;
    #[link(name="advapi32")]
    unsafe extern "system"{
        fn GetSecurityInfo(h:*mut c_void,kind:u32,info:u32,owner:*mut *mut c_void,group:*mut *mut c_void,dacl:*mut *mut c_void,sacl:*mut *mut c_void,sd:*mut *mut c_void)->u32;
        fn SetSecurityInfo(h:*mut c_void,kind:u32,info:u32,owner:*mut c_void,group:*mut c_void,dacl:*mut c_void,sacl:*mut c_void)->u32;
        fn GetSecurityDescriptorControl(sd:*mut c_void,control:*mut u16,revision:*mut u32)->i32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(sd:*mut c_void,revision:u32,info:u32,out:*mut *mut u16,len:*mut u32)->i32;
    }
    #[link(name="kernel32")]
    unsafe extern "system"{fn LocalFree(p:*mut c_void)->*mut c_void;}
    fn handle(path:&Path,write:bool)->Result<File>{
        safe_fs::plain_file(path)?;
        let file=OpenOptions::new().access_mode(0x20000|0x80|if write{0x40000}else{0})
            .share_mode(1).custom_flags(0x00200000).open(path).map_err(|_|Error::Access)?;
        let m=file.metadata().map_err(|_|Error::Access)?;
        if !m.is_file()||m.file_type().is_symlink()||m.file_attributes()&0x400!=0{return Err(Error::Insecure)}
        Ok(file)
    }
    struct Mem(*mut c_void);
    impl Drop for Mem{fn drop(&mut self){if !self.0.is_null(){unsafe{LocalFree(self.0);}}}}
    pub(super) struct Snapshot{_descriptor:Mem,dacl:*mut c_void,protected:bool,sddl:String}
    impl Snapshot{
        pub(super) fn read(path:&Path)->Result<Self>{let f=handle(path,false)?;Self::from_file(&f)}
        fn from_file(file:&File)->Result<Self>{
            unsafe{
                let mut sd=ptr::null_mut();let mut dacl=ptr::null_mut();
                if GetSecurityInfo(file.as_raw_handle(),1,DACL,ptr::null_mut(),ptr::null_mut(),&mut dacl,ptr::null_mut(),&mut sd)!=0{return Err(Error::Access)}
                let descriptor=Mem(sd);
                if sd.is_null() || dacl.is_null(){return Err(Error::Insecure)}
                let mut control=0;let mut rev=0;
                if GetSecurityDescriptorControl(sd,&mut control,&mut rev)==0{return Err(Error::Access)}
                let mut out=ptr::null_mut();let mut len=0;
                let ok=ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,1,DACL,&mut out,&mut len);
                let _text=Mem(out.cast());
                if ok==0 || out.is_null() || len==0 || len>65536{return Err(Error::Access)}
                let text=String::from_utf16_lossy(std::slice::from_raw_parts(out,len as usize)).trim_end_matches('\0').to_owned();
                Ok(Self{_descriptor:descriptor,dacl,protected:control&0x1000!=0,sddl:text})
            }
        }
        pub(super) fn ensure(&self,path:&Path)->Result<()>{
            let before=Self::read(path)?;
            if before.protected==self.protected && file_dacl_equivalent(&before.sddl,&self.sddl){return Ok(())}
            let file=handle(path,true)?;
            let info=DACL|if self.protected{PROTECTED}else{UNPROTECTED};
            if unsafe{SetSecurityInfo(file.as_raw_handle(),1,info,ptr::null_mut(),ptr::null_mut(),self.dacl,ptr::null_mut())}!=0{return Err(Error::Access)}
            let after=Self::from_file(&file)?;
            if after.protected!=self.protected || !file_dacl_equivalent(&after.sddl,&self.sddl){
                if std::env::var("GITHUB_ACTIONS").as_deref()==Ok("true"){
                    eprintln!("FULL_UPDATE_ACL_MISMATCH expected={} actual={}",self.sddl,after.sddl);
                }
                return Err(Error::Recovery)
            }
            Ok(())
        }
    }
}
#[cfg(not(windows))]
mod acl {
    use super::*;
    pub(super) struct Snapshot;
    impl Snapshot{
        pub(super) fn read(_: &Path)->Result<Self>{Err(Error::Platform)}
        pub(super) fn ensure(&self,_:&Path)->Result<()>{Err(Error::Platform)}
    }
}
struct Changed { dst:PathBuf, backup:PathBuf, old:Option<String>, new:String, cap:usize, acl:Option<acl::Snapshot> }
/// Retain backup artifacts until success is verified. Individual renames are
/// atomic on the same volume; rollback is deliberately explicit and verified.
pub struct Transaction {
    root: DirectoryLock,
    stage: DirectoryLock,
    licenses: Option<DirectoryLock>,
    created_licenses: bool,
    changes:Vec<Changed>,
    expected_exe: Option<String>,
}
impl Transaction {
    pub fn new(root:&Path,stage:&Path)->Result<Self> {
        if stage.parent()!=Some(root) || !stage.file_name().and_then(|s|s.to_str()).is_some_and(valid_stage_name) {return Err(Error::Insecure)}
        let root=DirectoryLock::open(root)?;
        let stage=DirectoryLock::open(stage)?;
        let exe=root.path.join(ROOT_EXE);
        safe_fs::plain_file(&exe)?;
        let licenses=root.path.join("LICENSES");
        let (licenses,created_licenses)=match fs::symlink_metadata(&licenses) {
            Ok(_)=>(DirectoryLock::open(&licenses)?,false),
            Err(e) if e.kind()==std::io::ErrorKind::NotFound=>{
                fs::create_dir(&licenses).map_err(|_|Error::Access)?;
                (DirectoryLock::open(&licenses)?,true)
            }
            Err(_)=>return Err(Error::Access),
        };
        Ok(Self{root,stage,licenses:Some(licenses),created_licenses,changes:vec![],expected_exe:None})
    }
    pub fn apply(&mut self, mut package:PreparedPackage)->Result<()> {
        if package._dir.path!=self.stage.path || package.files.len()!=FILES.len(){return Err(Error::Insecure)}
        self.expected_exe=Some(package.files[4].0.clone());
        for (index,(rel,id,cap)) in FILES.into_iter().enumerate() {
            let dst=self.root.path.join(rel);
            let src=self.stage.path.join(format!("new-{id}"));
            let backup=self.stage.path.join(format!("old-{id}"));
            let new=package.files[index].0.clone();
            // Validate while held against writers; release only immediately before rename.
            if file_digest(&src,cap)?!=new{return Err(Error::Insecure)}
            drop(package.files[index].1.take());
            let old=optional_digest(&dst,cap)?;
            if rel==ROOT_EXE && old.is_none(){return Err(Error::Missing)}
            if !fs::symlink_metadata(&backup).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound){return Err(Error::Conflict)}
            if old.as_deref()==Some(new.as_str()){continue}
            // Include the in-flight file: ReplaceFileW can return failure
            // after moving the original to its backup name.
            let acl=if old.is_some(){Some(acl::Snapshot::read(&dst)?)}else{None};
            self.changes.push(Changed{dst:dst.clone(),backup:backup.clone(),old:old.clone(),new:new.clone(),cap,acl});
            if old.is_some(){
                let deadline=std::time::Instant::now()+Duration::from_secs(if rel==ROOT_EXE{15}else{1});
                loop {
                    if replace(&dst,&src,Some(&backup)).is_ok(){break}
                    if std::time::Instant::now()>=deadline
                        || optional_digest(&dst,cap)?!=old
                        || !fs::symlink_metadata(&backup).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound)
                        || optional_digest(&src,cap)?.as_deref()!=Some(new.as_str()) {return Err(Error::Access)}
                    std::thread::sleep(Duration::from_millis(150));
                }
            }else{
                // Create adjacent temporary file so a missing companion
                // inherits the target directory's ordinary ACL.
                let temp=dst.parent().ok_or(Error::Invalid)?.join(format!(".sr-update-{}.tmp",uuid::Uuid::new_v4().simple()));
                let data=bounded_read(safe_fs::lock_file(&src)?,cap)?;
                let result=(||{let mut f=OpenOptions::new().write(true).create_new(true).open(&temp).map_err(|_|Error::Access)?;
                    f.write_all(&data).and_then(|_|f.sync_all()).map_err(|_|Error::Io)?;drop(f);
                    move_new(&temp,&dst)
                })();
                if result.is_err(){let _=fs::remove_file(&temp);return result}
            }
            if file_digest(&dst,cap)?!=new { return Err(Error::Insecure); }
            if let Some(original)=self.changes.last().and_then(|c|c.acl.as_ref()){original.ensure(&dst)?;}
            if let Some(old)=old { if file_digest(&backup,cap)?!=old {return Err(Error::Recovery)} }
        }
        Ok(())
    }
    pub fn lock_verified_exe(&self)->Result<File>{
        let file=safe_fs::lock_file(&self.root.path.join(ROOT_EXE))?;
        let bytes=bounded_read(&file,MAX_BINARY)?;
        if self.expected_exe.as_deref()!=Some(digest(&bytes).as_str()){return Err(Error::Insecure)}
        Ok(file)
    }
    pub fn rollback(&mut self)->Result<()> {
        let mut failed=false;
        for c in self.changes.iter().rev(){
            let result=(|| -> Result<()> {
                let current=optional_digest(&c.dst,c.cap)?;
                match &c.old {
                    Some(old) if current.as_ref()==Some(old)=>c.acl.as_ref().ok_or(Error::Recovery)?.ensure(&c.dst),
                    Some(old)=>{
                        if file_digest(&c.backup,c.cap)?!=*old {return Err(Error::Recovery)}
                        if current.as_ref()==Some(&c.new){
                            let deadline=std::time::Instant::now()+Duration::from_secs(8);
                            loop{
                                if replace(&c.dst,&c.backup,None).is_ok(){break}
                                if optional_digest(&c.dst,c.cap)?.as_ref()==Some(old){break}
                                if std::time::Instant::now()>=deadline
                                    || optional_digest(&c.dst,c.cap)?.as_ref()!=Some(&c.new)
                                    || optional_digest(&c.backup,c.cap)?.as_ref()!=Some(old){return Err(Error::Recovery)}
                                std::thread::sleep(Duration::from_millis(100));
                            }
                        }else if current.is_none(){move_new(&c.backup,&c.dst)?;}else{return Err(Error::Recovery)}
                        if file_digest(&c.dst,c.cap)?!=*old{return Err(Error::Recovery)}
                        c.acl.as_ref().ok_or(Error::Recovery)?.ensure(&c.dst)
                    }
                    None if current.is_none()=>Ok(()),
                    None if current.as_ref()==Some(&c.new)=>{fs::remove_file(&c.dst).map_err(|_|Error::Access)?;Ok(())}
                    None=>Err(Error::Recovery),
                }
            })();
            failed|=result.is_err();
        }
        if self.created_licenses{
            drop(self.licenses.take());
            if fs::remove_dir(self.root.path.join("LICENSES")).is_err(){failed=true}
        }
        if failed{Err(Error::Recovery)}else{self.changes.clear();Ok(())}
    }
    pub fn commit(self)->Result<()>{
        safe_fs::atomic_replace(&self.stage,"complete",b"success\n").map(|_|())
    }
}
/// Hold the existing exclusive native vault throughout replacement and
/// offline health-check. The lock also precludes concurrent SmartRoute starts.
pub fn acquire_stopped(root:&Path)->Result<Vault>{
    let data=root.join("data");
    // Never create a new vault during a full update.
    let _dir=DirectoryLock::open(&data)?;
    safe_fs::plain_file(&data.join("native-user.sid"))?;
    if !no_recovery_marker(&data){return Err(Error::Recovery)}
    let start=std::time::Instant::now();
    loop{
        match Vault::open(&data){
            Ok(v)=>{if !no_recovery_marker(&data){return Err(Error::Recovery)}v.load()?;return Ok(v)}
            Err(Error::Conflict) if start.elapsed()<Duration::from_secs(12)=>std::thread::sleep(Duration::from_millis(100)),
            Err(e)=>return Err(e),
        }
    }
}
/// Remove only completed helper staging directories, never a partial/failed
/// transaction with potentially necessary recovery backups. No recursive walk.
pub fn mark_discardable(stage:&Path){
    if !stage.file_name().and_then(|s|s.to_str()).is_some_and(valid_stage_name){return}
    let Ok(dir)=DirectoryLock::open(stage) else{return};
    for (_,id,_) in FILES{if !fs::symlink_metadata(stage.join(format!("old-{id}"))).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound){return}}
    let _=safe_fs::atomic_replace(&dir,"complete",b"success\n");
}
pub fn discard_unapplied(stage:&Path){
    if !stage.file_name().and_then(|s|s.to_str()).is_some_and(valid_stage_name){return}
    let Ok(dir)=DirectoryLock::open(stage) else{return};
    // Never discard any directory containing backup files.
    for (_,id,_) in FILES{if !fs::symlink_metadata(stage.join(format!("old-{id}"))).is_err_and(|e|e.kind()==std::io::ErrorKind::NotFound){return}}
    let mut names=vec![HELPER_EXE.to_string()];
    for (_,id,_) in FILES{names.push(format!("new-{id}"));}
    for name in names{
        let p=dir.path.join(name);
        match safe_fs::plain_file(&p){Ok(_)=>{let _=fs::remove_file(p);},Err(Error::Missing)=>(),Err(_)=>return}
    }
    drop(dir);let _=fs::remove_dir(stage);
}
pub fn cleanup_completed(root:&Path){
    let Ok(_root)=DirectoryLock::open(root) else{return};
    let Ok(entries)=fs::read_dir(root) else{return};
    for entry in entries.flatten().take(128){
        let Some(name)=entry.file_name().to_str().map(str::to_owned) else{continue};
        if !valid_stage_name(&name){continue}
        let stage=entry.path();
        let Ok(dir)=DirectoryLock::open(&stage) else{continue};
        let Ok(marker)=safe_fs::lock_file(&stage.join("complete")) else{continue};
        if bounded_read(marker,32).ok().as_deref()!=Some(b"success\n") {continue}
        // All names are internal, with no arbitrary traversal.
        let mut ok=true;
        let mut names=vec![HELPER_EXE.to_string()];
        for (_,id,_) in FILES {names.push(format!("new-{id}"));names.push(format!("old-{id}"));}
        for name in names{
            let p=dir.path.join(name);
            match safe_fs::plain_file(&p){
                Ok(_)=>{if fs::remove_file(&p).is_err(){ok=false;}}
                Err(Error::Missing)=>(),
                Err(_)=>ok=false,
            }
        }
        if ok{let _=fs::remove_file(stage.join("complete"));drop(dir);let _=fs::remove_dir(&stage);}
    }
}

// Disposable CI uses the same parser and transaction with the actual built
// executable, never accepts a path to an arbitrary replacement binary.
pub const SMOKE_TRAILER: &[u8]=b"\nSMARTROUTE_FULL_UPDATE_CI_OLD_BINARY\n";
pub fn smoke_root(root:&Path)->bool{
    cfg!(windows) && std::env::var("GITHUB_ACTIONS").as_deref()==Ok("true")
        && root.parent().and_then(|p| fs::canonicalize(p).ok()).zip(fs::canonicalize(std::env::temp_dir()).ok()).is_some_and(|(a,b)|a==b)
        && root.file_name().and_then(|s|s.to_str()).is_some_and(|s|s.strip_prefix("sr-full-smoke-")
            .is_some_and(|x|x.len()==32&&x.bytes().all(|c|c.is_ascii_hexdigit())))
}
fn fixture_zip(exe:&[u8],wrapped:bool)->Result<Vec<u8>>{
    use zip::write::SimpleFileOptions;
    let mut z=zip::ZipWriter::new(Cursor::new(vec![]));
    let sums=format!("{}  {ROOT_EXE}\n",digest(exe));
    for ((name,_,_),data) in FILES.iter().zip([b"new readme\n".as_slice(), sums.as_bytes(),b"GPL fixture\n",b"Royalty fixture\n",exe]){
        z.start_file(if wrapped{format!("SmartRoute-Rust/{name}")}else{name.to_string()},SimpleFileOptions::default().compression_method(zip::CompressionMethod::Deflated)).map_err(|_|Error::Io)?;
        z.write_all(data).map_err(|_|Error::Io)?;
    }
    Ok(z.finish().map_err(|_|Error::Io)?.into_inner())
}
pub fn prepare_smoke(stage:&Path,root:&Path)->Result<PreparedPackage>{
    if !smoke_root(root)||stage.parent()!=Some(root){return Err(Error::Insecure)}
    let helper=bounded_read(safe_fs::lock_file(&stage.join(HELPER_EXE))?,MAX_BINARY)?;
    let exe=helper.strip_suffix(SMOKE_TRAILER).ok_or(Error::Insecure)?;
    let zip=fixture_zip(exe,false)?;
    let files=verify_package(&zip,zip.len() as u64,&digest(&zip),architecture()?)?;
    write_stage(stage,&files)
}

#[cfg(test)]
mod tests{
    use super::*;
    fn fake_exe()->Vec<u8>{
        let mut b=vec![0;256];
        b[..2].copy_from_slice(b"MZ");b[60..64].copy_from_slice(&64u32.to_le_bytes());b[64..68].copy_from_slice(b"PE\0\0");
        let arch:u16=match architecture().unwrap(){"x64"=>0x8664,"arm64"=>0xaa64,_=>0x014c};
        b[68..70].copy_from_slice(&arch.to_le_bytes());b[84..86].copy_from_slice(&96u16.to_le_bytes());
        b[86..88].copy_from_slice(&2u16.to_le_bytes());b[88..90].copy_from_slice(&0x20bu16.to_le_bytes());b[156..158].copy_from_slice(&2u16.to_le_bytes());b
    }
    #[test]
    fn only_automatic_inheritance_annotation_may_normalize(){
        let old="D:(A;ID;FA;;;SY)(A;;FR;;;BA)";
        assert!(file_dacl_equivalent(old,"D:AI(A;ID;FA;;;SY)(A;;FR;;;BA)"));
        assert!(!file_dacl_equivalent(old,"D:PAI(A;ID;FA;;;SY)(A;;FR;;;BA)"));
        assert!(!file_dacl_equivalent(old,"D:AI(A;ID;FA;;;SY)(A;;FA;;;BA)"));
        assert!(!file_dacl_equivalent(old,"D:AI(A;;FA;;;SY)(A;;FR;;;BA)"));
        assert!(!file_dacl_equivalent(old,"D:AI(A;;FR;;;BA)(A;ID;FA;;;SY)"));
        assert!(!file_dacl_equivalent(old,"D:ARAI(A;ID;FA;;;SY)(A;;FR;;;BA)"));
    }
    #[test]
    fn exact_package_and_digest(){
        let exe=fake_exe();let arch=architecture().unwrap();
        let zip=fixture_zip(&exe,false).unwrap();
        assert_eq!(verify_package(&zip,zip.len() as u64,&digest(&zip),arch).unwrap()[4],exe);
        assert_eq!(verify_zip(&fixture_zip(&exe,true).unwrap(),arch).unwrap()[4],exe);
        assert!(verify_package(&zip,zip.len() as u64,&"a".repeat(64),arch).is_err());
        assert!(verify_package(&zip,zip.len() as u64+1,&digest(&zip),arch).is_err());
        let mut console=fake_exe();console[156]=3;
        assert!(verify_zip(&fixture_zip(&console,false).unwrap(),arch).is_err());
    }
    #[test]
    fn rejects_traversal_unknown_duplicate_symlink_and_wrong_checksum(){
        use zip::write::SimpleFileOptions;
        let exe=fake_exe();
        let sums=format!("{}  {ROOT_EXE}\n",digest(&exe));
        'cases: for mode in 0..6{
            let mut z=zip::ZipWriter::new(Cursor::new(vec![]));
            for (i,((name,_,_),bytes)) in FILES.iter().zip([b"new readme".as_slice(),sums.as_bytes(),b"GPL",b"Royalty",&exe]).enumerate(){
                let name=if i==0{match mode{0=>"SmartRoute-Rust/../data/native-settings.dpapi".into(),1=>"SmartRoute-Rust/extra.exe".into(),2=>"SmartRoute-Rust/SHA256SUMS.txt".into(),5=>name.to_string(),_=>format!("SmartRoute-Rust/{name}")}}else{format!("SmartRoute-Rust/{name}")};
                if i==0 && mode==3 {z.add_symlink(name,"outside",SimpleFileOptions::default()).unwrap();continue;}
                if z.start_file(name,SimpleFileOptions::default()).is_err(){assert_eq!(mode,2);continue 'cases;}
                z.write_all(if i==1&&mode==4{b"bad checksum"}else{bytes}).unwrap();
            }
            let raw=z.finish().unwrap().into_inner();
            assert!(verify_zip(&raw,architecture().unwrap()).is_err(),"malformed ZIP {mode}");
        }
    }
    #[cfg(windows)]
    #[test]
    fn replacement_and_reverse_rollback_preserve_data_and_missing_companions(){
        let root=std::env::temp_dir().join(format!("sr-full-test-{}",uuid::Uuid::new_v4().simple()));
        fs::create_dir(&root).unwrap();fs::create_dir(root.join("data")).unwrap();
        fs::write(root.join("data/sentinel"),b"private state").unwrap();
        let mut old=fake_exe();old[200]=1;
        fs::write(root.join(ROOT_EXE),&old).unwrap();fs::write(root.join("README.txt"),b"old").unwrap();
        let stage=root.join(format!("{PREFIX}{}",uuid::Uuid::new_v4().simple()));fs::create_dir(&stage).unwrap();
        let zip=fixture_zip(&fake_exe(),false).unwrap();
        let package=write_stage(&stage,&verify_zip(&zip,architecture().unwrap()).unwrap()).unwrap();
        let mut tx=Transaction::new(&root,&stage).unwrap();
        tx.apply(package).unwrap();
        assert_eq!(fs::read(root.join(ROOT_EXE)).unwrap(),fake_exe());
        assert_eq!(fs::read(root.join("data/sentinel")).unwrap(),b"private state");
        assert!(root.join("LICENSES/Slint-GPL-3.0-only.txt").exists());
        tx.rollback().unwrap();
        assert_eq!(fs::read(root.join(ROOT_EXE)).unwrap(),old);
        assert_eq!(fs::read(root.join("README.txt")).unwrap(),b"old");
        assert!(!root.join("SHA256SUMS.txt").exists());assert!(!root.join("LICENSES").exists());
        assert_eq!(fs::read(root.join("data/sentinel")).unwrap(),b"private state");
        drop(tx);fs::remove_dir_all(root).unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn partially_applied_transaction_restores_earlier_files(){
        let root=std::env::temp_dir().join(format!("sr-full-test-{}",uuid::Uuid::new_v4().simple()));
        fs::create_dir(&root).unwrap();fs::create_dir(root.join("data")).unwrap();fs::create_dir(root.join("LICENSES")).unwrap();
        fs::create_dir(root.join("LICENSES/Slint-GPL-3.0-only.txt")).unwrap(); // invalid target
        fs::write(root.join("README.txt"),b"before").unwrap();
        fs::write(root.join("data/sentinel"),b"private state").unwrap();
        let mut old=fake_exe();old[200]=9;fs::write(root.join(ROOT_EXE),&old).unwrap();
        let stage=root.join(format!("{PREFIX}{}",uuid::Uuid::new_v4().simple()));fs::create_dir(&stage).unwrap();
        let zip=fixture_zip(&fake_exe(),false).unwrap();
        let package=write_stage(&stage,&verify_zip(&zip,architecture().unwrap()).unwrap()).unwrap();
        let mut tx=Transaction::new(&root,&stage).unwrap();
        assert_eq!(tx.apply(package),Err(Error::Insecure));
        assert!(root.join("SHA256SUMS.txt").is_file()); // earlier companion created
        tx.rollback().unwrap();
        assert_eq!(fs::read(root.join("README.txt")).unwrap(),b"before");
        assert!(!root.join("SHA256SUMS.txt").exists());
        assert_eq!(fs::read(root.join(ROOT_EXE)).unwrap(),old);
        assert!(root.join("LICENSES/Slint-GPL-3.0-only.txt").is_dir());
        assert_eq!(fs::read(root.join("data/sentinel")).unwrap(),b"private state");
        drop(tx);fs::remove_dir_all(root).unwrap();
    }

}
