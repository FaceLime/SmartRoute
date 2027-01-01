//! Full update helper process: no command interpreter, arbitrary executable
//! paths, elevation, or network actions after the session is stopped.
use crate::ipc::VERSION;
use smartroute_native::{update::{full,Version},Error,Result};
use std::{
    io::{Read,Write},
    path::{Path,PathBuf},
    process::{Child,ChildStdin,Command,Stdio},
    sync::mpsc,
    time::Duration,
};
fn line(mut input:impl Read)->Result<String>{
    let mut b=vec![];
    for _ in 0..512{
        let mut c=[0];
        input.read_exact(&mut c).map_err(|_|Error::Io)?;
        if c[0]==b'\n'{return String::from_utf8(b).map_err(|_|Error::Invalid)}
        if !c[0].is_ascii_graphic() && c[0]!=b' ' {return Err(Error::Invalid)}
        b.push(c[0]);
    }
    Err(Error::Limit)
}
fn request(mut out:impl Write,s:&str)->Result<()>{
    out.write_all(s.as_bytes()).and_then(|_|out.write_all(b"\n")).and_then(|_|out.flush()).map_err(|_|Error::Io)
}
fn nonce(s:&str)->bool{s.len()==32 && s.bytes().all(|c|c.is_ascii_hexdigit())}
fn wait_line(child:&mut Child,timeout:Duration)->Result<String>{
    let output=child.stdout.take().ok_or(Error::Io)?;
    let (tx,rx)=mpsc::sync_channel(1);
    std::thread::spawn(move||{let _=tx.send(line(output));});
    match rx.recv_timeout(timeout){
        Ok(Ok(s))=>Ok(s),
        _=>{let _=child.kill();let _=child.wait();Err(Error::Io)}
    }
}
pub struct PreparedHelper{
    child:Option<Child>,
    input:ChildStdin,
    nonce:String,
    stage:PathBuf,
}
impl PreparedHelper{
    pub fn authorize(mut self)->Result<()>{
        request(&mut self.input,&format!("APPLY {}",self.nonce))?;
        // Now the helper waits for the owner's vault/file locks to release.
        // Dropping Child does not terminate it.
        self.child.take();
        Ok(())
    }
}
impl Drop for PreparedHelper{
    fn drop(&mut self){
        if let Some(mut child)=self.child.take(){let _=child.kill();let _=child.wait();full::discard_unapplied(&self.stage);}
    }
}
pub fn prepare(root:&Path,expected:Version,sha:&str)->Result<PreparedHelper>{start_helper(root,expected,sha,false)}
fn start_helper(root:&Path,expected:Version,sha:&str,smoke:bool)->Result<PreparedHelper>{
    let helper=full::create_helper(root)?;
    let stage=helper.path().parent().ok_or(Error::Invalid)?.to_owned();
    let launched=Command::new(helper.path()).arg(if smoke{"--full-update-smoke-helper"}else{"--full-update-helper"})
        .stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(if smoke{Stdio::inherit()}else{Stdio::null()}).spawn();
    drop(helper);
    let mut child=match launched{Ok(c)=>c,Err(_)=>{full::discard_unapplied(&stage);return Err(Error::Io)}};
    let Some(input)=child.stdin.take() else{let _=child.kill();let _=child.wait();full::discard_unapplied(&stage);return Err(Error::Io)};
    let n=uuid::Uuid::new_v4().simple().to_string();
    let mut h=PreparedHelper{child:Some(child),input,nonce:n.clone(),stage};
    request(&mut h.input,&format!("SRFULL/1 {expected} {sha} {n}"))?;
    let reply=wait_line(h.child.as_mut().ok_or(Error::Io)?,Duration::from_secs(170))?;
    if reply!=format!("READY {n}"){
        return Err(match reply.as_str(){"ERROR Insecure"=>Error::Insecure,"ERROR Access"=>Error::Access,"ERROR Conflict"=>Error::Conflict,"ERROR Limit"=>Error::Limit,_=>Error::Io});
    }
    Ok(h)
}
fn health(exe:&Path,expected:Version)->Result<()>{
    let n=uuid::Uuid::new_v4().simple().to_string();
    let mut child=Command::new(exe).args(["--full-update-health",&expected.to_string(),&n])
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_|Error::Io)?;
    let reply=wait_line(&mut child,Duration::from_secs(15));
    let start=std::time::Instant::now();
    loop{
        match child.try_wait(){
            Ok(Some(exit))=>return if exit.success() && reply.as_deref()==Ok(format!("HEALTH {n}").as_str()){Ok(())}else{Err(Error::Recovery)},
            Ok(None) if start.elapsed()<Duration::from_secs(3)=>std::thread::sleep(Duration::from_millis(40)),
            _=>{let _=child.kill();let _=child.wait();return Err(Error::Recovery)}
        }
    }
}
fn restart(exe:&Path,rolled_back:bool,smoke:bool)->Result<()>{
    let n=uuid::Uuid::new_v4().simple().to_string();
    let flag=if smoke{"--full-update-smoke-restart"}else{"--full-update-restart"};
    let mut child=Command::new(exe).args([flag,&n,if rolled_back{"rollback"}else{"success"}])
        .stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_|Error::Io)?;
    let reply=wait_line(&mut child,Duration::from_secs(35));
    if reply.as_deref()!=Ok(format!("STARTED {n}").as_str()){
        let _=child.kill();let _=child.wait();return Err(Error::Recovery)
    }
    if smoke{
        let start=std::time::Instant::now();
        loop{match child.try_wait(){
            Ok(Some(s))=>return if s.success(){Ok(())}else{Err(Error::Recovery)},
            Ok(None) if start.elapsed()<Duration::from_secs(12)=>std::thread::sleep(Duration::from_millis(50)),
            _=>{let _=child.kill();let _=child.wait();return Err(Error::Recovery)}
        }}
    }
    Ok(())
}
/// The helper owns vault lock during replacement and health test; no active
/// owner or TUN recovery marker can coexist. Only then restart the app.
fn install(root:&Path,stage:&Path,package:full::PreparedPackage,expected:Version,smoke:bool)->Result<()>{
    let vault=full::acquire_stopped(root)?;
    // Re-check that no other installation replaced our original while the
    // helper was downloading or awaiting owner shutdown.
    if full::stage_root(&stage.join(full::HELPER_EXE))?!=root{return Err(Error::Conflict)}
    let mut tx=full::Transaction::new(root,stage)?;
    let exe=root.join(full::ROOT_EXE);
    let applied=tx.apply(package).and_then(|_|{
        let _exe=tx.lock_verified_exe()?;
        health(&exe,expected)
    });
    if let Err(e)=applied{
        if smoke{eprintln!("FULL_UPDATE_FIXTURE_APPLY_OR_HEALTH_FAILURE {e:?}");}
        tx.rollback()?;
        drop(vault);
        restart(&exe,true,smoke)?;
        let _=tx.commit();
        return Err(Error::Invalid)
    }
    let verified=tx.lock_verified_exe()?;
    drop(vault);
    let restarted=restart(&exe,false,smoke);
    drop(verified);
    if restarted.is_err(){
        // Never replace a live image/owner: require exclusive lock again.
        let _vault=full::acquire_stopped(root)?;
        tx.rollback()?;
        drop(_vault);
        restart(&exe,true,smoke)?;
        return Err(Error::Invalid)
    }
    let _=tx.commit();
    Ok(())
}
#[cfg(windows)]
pub(crate) fn show_error(root:&Path,error:Error){
    use std::{os::windows::ffi::OsStrExt,ptr};
    #[link(name="user32")]
    unsafe extern "system" { fn MessageBoxW(hwnd:*mut core::ffi::c_void,text:*const u16,caption:*const u16,kind:u32)->i32; }
    let msg=if error==Error::Invalid {
        "Полное обновление не прошло проверку запуска. Предыдущие файлы восстановлены. TUN не включён автоматически.".to_string()
    }else{
        format!("Полное обновление не завершено ({error}). Данные не удалены. Не удаляйте папку sr-full-update-* рядом с SmartRoute.exe: она может содержать резервные файлы.\n{}",root.display())
    };
    let t=std::ffi::OsStr::new(&msg).encode_wide().chain([0]).collect::<Vec<_>>();
    let c="SmartRoute — обновление".encode_utf16().chain([0]).collect::<Vec<_>>();
    unsafe{MessageBoxW(ptr::null_mut(),t.as_ptr(),c.as_ptr(),0x10);}
}
#[cfg(not(windows))]
pub(crate) fn show_error(_: &Path,_:Error){}
pub fn helper(exe:&Path,smoke:bool)->Result<()>{
    let root=full::stage_root(exe)?;
    let stage=exe.parent().ok_or(Error::Invalid)?;
    if smoke&&!full::smoke_root(&root){return Err(Error::Insecure)}
    if !smoke&&smartroute_native::elevation::elevated().unwrap_or(true){return Err(Error::Access)}
    let mut input=std::io::stdin().lock();
    let hello=line(&mut input)?;
    let fields=hello.split(' ').collect::<Vec<_>>();
    if fields.len()!=4 || fields[0]!="SRFULL/1" || !nonce(fields[3]){return Err(Error::Insecure)}
    let expected=Version::parse(fields[1])?;
    let n=fields[3];
    let package=match if smoke{full::prepare_smoke(stage,&root)}else{full::prepare(stage,VERSION,expected,fields[2])}{
        Ok(p)=>p,Err(e)=>{full::mark_discardable(stage);let _=request(std::io::stdout(),&format!("ERROR {e:?}"));return Err(e)}
    };
    if request(std::io::stdout(),&format!("READY {n}")).is_err() || line(&mut input).as_deref()!=Ok(format!("APPLY {n}").as_str()) {
        drop(package);full::mark_discardable(stage);return Err(Error::Conflict)
    }
    let result=install(&root,stage,package,expected,smoke);
    if smoke {
        std::fs::write(root.join("smoke-result"),format!("{result:?}")).map_err(|_|Error::Io)?;
    }
    if let Err(e)=result{if !smoke{show_error(&root,e);}return Err(e)}
    Ok(())
}
pub fn health_entry(exe:&Path,version:&str,n:&str)->Result<()>{
    if !nonce(n)||Version::parse(version)?!=VERSION{return Err(Error::Conflict)}
    let data=exe.parent().ok_or(Error::Invalid)?.join("data");
    if !full::no_recovery_marker(&data){return Err(Error::Recovery)}
    // No owner, worker, core, proxy, DNS, auto-recovery or network requests.
    match smartroute_native::vault::inspect_legacy(&data.join("native-settings.dpapi")){
        Ok(_)|Err(Error::Missing)=>(),Err(e)=>return Err(e)
    }
    let _ui=crate::AppWindow::new().map_err(|_|Error::Io)?;
    request(std::io::stdout(),&format!("HEALTH {n}"))
}
pub fn ack(n:&str)->Result<()>{
    if !nonce(n){return Err(Error::Invalid)}
    request(std::io::stdout(),&format!("STARTED {n}"))
}
pub fn valid_restart(n:&str,status:&str)->bool{nonce(n)&&matches!(status,"success"|"rollback")}

pub fn smoke_root(root:&Path)->bool{full::smoke_root(root)}
pub fn smoke_hold(exe:&Path)->Result<()>{
    let root=exe.parent().ok_or(Error::Invalid)?;
    if !smoke_root(root){return Err(Error::Insecure)}
    let _vault=smartroute_native::vault::Vault::open(&root.join("data"))?;
    request(std::io::stdout(),"HOLDING")?;
    if line(std::io::stdin())?!="EXIT"{return Err(Error::Insecure)}
    Ok(())
}
#[cfg(windows)]
fn dacl(path:&Path)->Result<String>{
    use std::{ffi::c_void,os::windows::ffi::OsStrExt,ptr};
    #[link(name="advapi32")]
    unsafe extern "system"{
        fn GetNamedSecurityInfoW(name:*mut u16,object_type:u32,security_info:u32,owner:*mut *mut c_void,group:*mut *mut c_void,dacl:*mut *mut c_void,sacl:*mut *mut c_void,descriptor:*mut *mut c_void)->u32;
        fn ConvertSecurityDescriptorToStringSecurityDescriptorW(descriptor:*mut c_void,revision:u32,security_info:u32,out:*mut *mut u16,len:*mut u32)->i32;
    }
    #[link(name="kernel32")]
    unsafe extern "system"{fn LocalFree(p:*mut c_void)->*mut c_void;}
    let mut name=path.as_os_str().encode_wide().chain([0]).collect::<Vec<_>>();
    unsafe{
        let mut sd=ptr::null_mut();
        if GetNamedSecurityInfoW(name.as_mut_ptr(),1,4,ptr::null_mut(),ptr::null_mut(),ptr::null_mut(),ptr::null_mut(),&mut sd)!=0{return Err(Error::Access)}
        let mut p=ptr::null_mut();let mut n=0;
        let ok=ConvertSecurityDescriptorToStringSecurityDescriptorW(sd,1,4,&mut p,&mut n);
        LocalFree(sd);
        if ok==0||p.is_null()||n==0||n>65536{return Err(Error::Access)}
        let raw=std::slice::from_raw_parts(p,n as usize);
        let s=String::from_utf16_lossy(raw).trim_end_matches('\0').to_owned();
        LocalFree(p.cast());
        Ok(s)
    }
}
#[cfg(not(windows))]
fn dacl(_: &Path)->Result<String>{Err(Error::Platform)}

/// Real process fixture, entirely under a unique GitHub runner temp directory.
/// A self-copy with an appended marker represents the installed prior image;
/// the archive contains the exact built executable with that marker removed.
pub fn smoke(exe:&Path)->Result<()>{
    use std::fs;
    use smartroute_native::{state::State,vault::Vault};
    if !cfg!(windows)||std::env::var("GITHUB_ACTIONS").as_deref()!=Ok("true"){return Err(Error::Insecure)}
    let original=fs::read(exe).map_err(|_|Error::Io)?;
    for rollback in [false,true]{
        let root=std::env::temp_dir().join(format!("sr-full-smoke-{}",uuid::Uuid::new_v4().simple()));
        fs::create_dir(&root).map_err(|_|Error::Io)?;
        if !smoke_root(&root){return Err(Error::Insecure)}
        let target=root.join(full::ROOT_EXE);
        let mut old=original.clone();old.extend_from_slice(full::SMOKE_TRAILER);
        fs::write(&target,&old).map_err(|_|Error::Io)?;
        fs::write(root.join("README.txt"),b"original docs").map_err(|_|Error::Io)?;
        let data=root.join("data");
        let v=Vault::open(&data)?;
        let mut state=State::initial();
        state.native_tun=Some(smartroute_native::state::TunPreferences{quad9:true,hybrid:false,auto_recover:true});
        v.save(&state)?;
        let sealed=fs::read(data.join("native-settings.dpapi")).map_err(|_|Error::Io)?;
        let exe_acl=dacl(&target)?;
        let readme_acl=dacl(&root.join("README.txt"))?;
        let vault_acl=dacl(&data.join("native-settings.dpapi"))?;
        fs::create_dir(data.join("cores")).map_err(|_|Error::Io)?;
        fs::write(data.join("cores/test-sentinel"),b"retain core").map_err(|_|Error::Io)?;
        // Actual exclusive vault prevents a second owner; marker blocks even
        // a stopped update. No live capture is performed in this fixture.
        if Vault::open(&data).is_ok(){return Err(Error::Conflict)}
        fs::write(data.join("tun-recovery.json"),b"marker").map_err(|_|Error::Io)?;
        if full::acquire_stopped(&root).err()!=Some(Error::Recovery){return Err(Error::Insecure)}
        fs::remove_file(data.join("tun-recovery.json")).map_err(|_|Error::Io)?;
        drop(v);
        let mut holder=Command::new(&target).arg("--full-update-smoke-hold").stdin(Stdio::piped()).stdout(Stdio::piped()).stderr(Stdio::null()).spawn().map_err(|_|Error::Io)?;
        if wait_line(&mut holder,Duration::from_secs(8))?!="HOLDING"{let _=holder.kill();return Err(Error::Io)}
        let expected=if rollback{Version(99,0,0)}else{VERSION};
        let helper=start_helper(&target,expected,"fixture",true)?;
        // While the owner holds the vault, readiness cannot imply permission
        // to replace the executable. Preparation must not touch the target.
        if fs::read(&target).map_err(|_|Error::Io)?!=old{return Err(Error::Insecure)}
        helper.authorize()?;
        std::thread::sleep(Duration::from_millis(300));
        if fs::read(&target).map_err(|_|Error::Io)?!=old{let _=holder.kill();return Err(Error::Insecure)}
        request(holder.stdin.take().ok_or(Error::Io)?,"EXIT")?;
        let start=std::time::Instant::now();
        loop{match holder.try_wait(){Ok(Some(s)) if s.success()=>break,Ok(None) if start.elapsed()<Duration::from_secs(8)=>std::thread::sleep(Duration::from_millis(50)),_=>{let _=holder.kill();return Err(Error::Io)}}}
        eprintln!("FULL_UPDATE_FIXTURE_OWNER_EXITED rollback={rollback}");
        let start=std::time::Instant::now();
        let result=loop{
            if let Ok(r)=fs::read_to_string(root.join("smoke-result")){
                if !r.is_empty(){break r}
            }
            if start.elapsed()>Duration::from_secs(100){return Err(Error::Io)}
            std::thread::sleep(Duration::from_millis(100));
        };
        eprintln!("FULL_UPDATE_FIXTURE_RESULT rollback={rollback}: {result}");
        let exe_expected=if rollback{&old}else{&original};
        let exe_exact=fs::read(&target).map_err(|_|Error::Io)?.as_slice()==exe_expected.as_slice();
        let docs_expected=if rollback{
            fs::read(root.join("README.txt")).map_err(|_|Error::Io)?==b"original docs"
                &&!root.join("SHA256SUMS.txt").exists()&&!root.join("LICENSES").exists()
        }else{
            root.join("SHA256SUMS.txt").is_file()&&root.join("LICENSES/Slint-GPL-3.0-only.txt").is_file()
        };
        let v=Vault::open(&data)?;
        let state_exact=v.load()?.native_tun.is_some_and(|p|p.quad9&&p.auto_recover&&!p.hybrid);
        let dpapi_exact=fs::read(data.join("native-settings.dpapi")).map_err(|_|Error::Io)?==sealed;
        let core_exact=fs::read(data.join("cores/test-sentinel")).map_err(|_|Error::Io)?==b"retain core";
        let marker_absent=full::no_recovery_marker(&data);
        let actual_exe_acl=dacl(&target)?;
        let actual_readme_acl=dacl(&root.join("README.txt"))?;
        let actual_vault_acl=dacl(&data.join("native-settings.dpapi"))?;
        let exe_acl_exact=full::file_dacl_equivalent(&actual_exe_acl,&exe_acl);
        let readme_acl_exact=full::file_dacl_equivalent(&actual_readme_acl,&readme_acl);
        let vault_acl_exact=actual_vault_acl==vault_acl;
        eprintln!("FULL_UPDATE_RETENTION rollback={rollback} exe={exe_exact} docs={docs_expected} state={state_exact} dpapi={dpapi_exact} cores={core_exact} no_marker={marker_absent} exe_acl={exe_acl_exact} readme_acl={readme_acl_exact} vault_acl={vault_acl_exact}");
        if !exe_acl_exact{eprintln!("FULL_UPDATE_EXE_DACL expected={exe_acl} actual={actual_exe_acl}")}
        if !readme_acl_exact{eprintln!("FULL_UPDATE_README_DACL expected={readme_acl} actual={actual_readme_acl}")}
        if !vault_acl_exact{eprintln!("FULL_UPDATE_VAULT_DACL expected={vault_acl} actual={actual_vault_acl}")}
        if result!=(if rollback{"Err(Invalid)"}else{"Ok(())"})
            ||!exe_exact||!docs_expected||!state_exact||!dpapi_exact||!core_exact||!marker_absent
            ||!exe_acl_exact||!readme_acl_exact||!vault_acl_exact{return Err(Error::Recovery)}
        if !rollback{full::cleanup_completed(&root);}
        drop(v);
        // Wait for detached helper image to exit before removing CI fixture.
        let start=std::time::Instant::now();
        loop{
            if fs::remove_dir_all(&root).is_ok(){break}
            if start.elapsed()>Duration::from_secs(8){return Err(Error::Io)}
            std::thread::sleep(Duration::from_millis(100));
        }
    }
    Ok(())
}
