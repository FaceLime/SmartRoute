//! Owned core lifecycle. System TUN is separately gated by an explicit reviewed
//! Windows snapshot, encrypted node profile, authenticated controller and rollback marker.
//! Process and configs are private to a newly created portable runtime folder.
use crate::{
    config::{Compiled, Ports},
    state::State,
    Error, Result,
};
use reqwest::{blocking::Client, redirect::Policy, Method};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};

pub struct VerifiedCore {
    path: PathBuf,
    digest: String,
    _dir: crate::safe_fs::DirectoryLock,
    _file: fs::File,
}
impl VerifiedCore {
    /// Callers must get expected digest from an independently verified official asset;
    /// the digest is not a substitute for trusted provenance.
    pub fn from_verified_digest(path: &Path, expected: &str) -> Result<Self> {
        let parent = path.parent().ok_or(Error::Invalid)?;
        let dir = crate::safe_fs::DirectoryLock::open(if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        })?;
        let path = dir.path.join(path.file_name().ok_or(Error::Invalid)?);
        let mut f = crate::safe_fs::lock_file(&path)?;
        let m = f.metadata().map_err(|_| Error::Access)?;
        if m.len() == 0 || m.len() > 150_000_000 {
            return Err(Error::Limit);
        }
        let mut hasher = Sha256::new();
        std::io::copy(&mut (&mut f).take(150_000_001), &mut hasher).map_err(|_| Error::Io)?;
        let digest = format!("{:x}", hasher.finalize());
        if digest != expected.to_ascii_lowercase() {
            return Err(Error::Insecure);
        }
        Ok(Self {
            path,
            digest,
            _dir: dir,
            _file: f,
        })
    }
    pub(crate) fn path_for_guard(&self) -> Result<String> {
        self.path.to_str().map(str::to_owned).ok_or(Error::Invalid)
    }
    fn recheck(&self) -> Result<()> {
        Self::from_verified_digest(&self.path, &self.digest).map(|_| ())
    }
}
struct RunDir(PathBuf);
impl RunDir {
    fn new(root: &Path) -> Result<Self> {
        let m = fs::symlink_metadata(root).map_err(|_| Error::Access)?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(Error::Insecure);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::MetadataExt;
            if m.file_attributes() & 0x400 != 0 {
                return Err(Error::Insecure);
            }
        }
        let root = root.canonicalize().map_err(|_| Error::Access)?;
        let p = root.join(format!("sr-run-{}", uuid::Uuid::new_v4().simple()));
        if !crate::elevation::create_private(&p)? {
            return Err(Error::Conflict);
        }
        Ok(Self(p))
    }
    fn file(&self, name: &str, v: &Value) -> Result<PathBuf> {
        let p = self.0.join(name);
        let mut o = OpenOptions::new();
        o.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            o.mode(0o600);
        }
        let mut f = o.open(&p).map_err(|_| Error::Access)?;
        serde_json::to_writer(&mut f, v).map_err(|_| Error::Io)?;
        f.sync_all().map_err(|_| Error::Io)?;
        Ok(p)
    }
}
impl Drop for RunDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[cfg(windows)]
mod job {
    use crate::{Error, Result};
    use std::{os::windows::io::AsRawHandle, process::Child, ptr};
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        System::JobObjects::{
            AssignProcessToJobObject, CreateJobObjectW, JobObjectExtendedLimitInformation,
            SetInformationJobObject, JOBOBJECT_EXTENDED_LIMIT_INFORMATION,
            JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
        },
    };
    pub struct Job(HANDLE);
    // Owning Windows kernel handle may be used and closed from worker threads.
    unsafe impl Send for Job {}
    impl Job {
        pub fn attach(child: &Child) -> Result<Self> {
            unsafe {
                let h = CreateJobObjectW(ptr::null(), ptr::null());
                if h.is_null() {
                    return Err(Error::Io);
                }
                let job = Self(h);
                let mut info: JOBOBJECT_EXTENDED_LIMIT_INFORMATION = std::mem::zeroed();
                info.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
                if SetInformationJobObject(
                    h,
                    JobObjectExtendedLimitInformation,
                    &info as *const _ as *const _,
                    std::mem::size_of_val(&info) as u32,
                ) == 0
                    || AssignProcessToJobObject(h, child.as_raw_handle() as HANDLE) == 0
                {
                    return Err(Error::Io);
                }
                Ok(job)
            }
        }
    }
    impl Drop for Job {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}
struct OwnedChild {
    child: Child,
    #[cfg(windows)]
    _job: job::Job,
}
impl OwnedChild {
    fn spawn(command: &mut Command) -> Result<Self> {
        command
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(windows)]
        {
            use std::os::windows::process::CommandExt;
            command.creation_flags(0x08000000);
        }
        let child = command.spawn().map_err(|_| Error::Io)?;
        #[cfg(windows)]
        {
            let mut child = child;
            let job = match job::Job::attach(&child) {
                Ok(j) => j,
                Err(e) => {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err(e);
                }
            };
            Ok(Self { child, _job: job })
        }
        #[cfg(not(windows))]
        {
            Ok(Self { child })
        }
    }
    fn running(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
    fn wait_for_exit(&mut self, limit: Duration) -> Result<()> {
        let start = Instant::now();
        loop {
            match self.child.try_wait() {
                Ok(Some(status)) => {
                    return if status.success() {
                        Ok(())
                    } else {
                        Err(Error::Invalid)
                    }
                }
                Ok(None) if start.elapsed() < limit => thread::sleep(Duration::from_millis(25)),
                Ok(None) => return Err(Error::Io),
                Err(_) => return Err(Error::Io),
            }
        }
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn command(core: &VerifiedCore) -> Command {
    let mut c = Command::new(&core.path);
    for (key, _) in std::env::vars_os() {
        let upper = key.to_string_lossy().to_ascii_uppercase();
        if [
            "CLASH_",
            "MIHOMO_",
            "XRAY_",
            "XRAY.",
            "V2RAY_",
            "V2RAY.",
            "SKIP_SYSTEM_IPV6_CHECK",
            "SSLKEYLOGFILE",
            "HYSTERIA_",
        ]
        .iter()
        .any(|prefix| upper.starts_with(prefix))
        {
            c.env_remove(key);
        }
    }
    c.env_remove("HTTP_PROXY")
        .env_remove("HTTPS_PROXY")
        .env_remove("ALL_PROXY")
        .env_remove("http_proxy")
        .env_remove("https_proxy")
        .env_remove("all_proxy");
    c
}
fn reserve_ports(state: &State) -> Result<(Ports, Vec<TcpListener>)> {
    let mut held = Vec::new();
    let mut take = || -> Result<u16> {
        let l = TcpListener::bind("127.0.0.1:0").map_err(|_| Error::Io)?;
        let port = l.local_addr().map_err(|_| Error::Io)?.port();
        held.push(l);
        Ok(port)
    };
    let mixed = take()?;
    let controller = take()?;
    let probes = (0..state.settings.parallel)
        .map(|_| take())
        .collect::<Result<Vec<_>>>()?;
    let mut bridges = BTreeMap::new();
    for n in state
        .all_nodes()
        .into_iter()
        .filter(|n| !n.excluded && n.is_xray())
    {
        bridges.insert(n.id.clone(), take()?);
    }
    Ok((
        Ports {
            mixed,
            controller,
            probes,
            bridges,
        },
        held,
    ))
}
fn local(addr: u16) -> SocketAddr {
    SocketAddr::from(([127, 0, 0, 1], addr))
}
fn socks_auth(port: u16, secret: &str) -> Result<()> {
    let mut t = TcpStream::connect_timeout(&local(port), Duration::from_millis(350))
        .map_err(|_| Error::Io)?;
    t.set_read_timeout(Some(Duration::from_millis(500)))
        .map_err(|_| Error::Io)?;
    t.set_write_timeout(Some(Duration::from_millis(500)))
        .map_err(|_| Error::Io)?;
    t.write_all(&[5, 1, 2]).map_err(|_| Error::Io)?;
    let mut r = [0; 2];
    t.read_exact(&mut r).map_err(|_| Error::Io)?;
    if r != [5, 2] {
        return Err(Error::Insecure);
    }
    let user = b"smartroute";
    let pass = secret.as_bytes();
    let mut msg = vec![1, user.len() as u8];
    msg.extend(user);
    msg.push(pass.len() as u8);
    msg.extend(pass);
    t.write_all(&msg).map_err(|_| Error::Io)?;
    t.read_exact(&mut r).map_err(|_| Error::Io)?;
    if r != [1, 0] {
        return Err(Error::Insecure);
    }
    Ok(())
}
#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum TunStartStage {
    Preflight,
    RecoveryMarker,
    Compile,
    CoreBootstrap,
    PostBootstrapPreflight,
    RouteSelection,
    EnableTun,
    CaptureObservation,
    Rollback,
}
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct TunStartFailure {
    pub stage: TunStartStage,
    pub error: Error,
    pub observation: Option<crate::windows_network::Observation>,
    /// Elapsed capture observation time, not the entire activation.
    pub capture_ms: Option<u64>,
    /// Some(true) only when rollback was verified; None before activation.
    pub rollback_confirmed: Option<bool>,
    pub original_stage: Option<TunStartStage>,
    pub original_error: Option<Error>,
}
/// A session is an owned process set. No attaching to arbitrary running processes.
struct SystemRun {
    before: crate::windows_network::Snapshot,
    device: String,
    allow_new_local_dns: bool,
    marker: PathBuf,
    marker_data: Vec<u8>,
}
pub struct CoreSession {
    mihomo: OwnedChild,
    xray: Option<OwnedChild>,
    _dir: RunDir,
    compiled: Compiled,
    client: Client,
    allowed: BTreeMap<String, BTreeSet<String>>,
    system: Option<SystemRun>,
}
impl CoreSession {
    pub fn start_isolated(
        state: &State,
        root: &Path,
        mihomo: &VerifiedCore,
        xray: Option<&VerifiedCore>,
    ) -> Result<Self> {
        let (ports, held) = reserve_ports(state)?;
        let secret = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let compiled = crate::config::compile_isolated(state, ports, secret)?;
        Self::start_compiled(compiled, held, root, mihomo, xray)
    }
    fn start_compiled(
        compiled: Compiled,
        held: Vec<TcpListener>,
        root: &Path,
        mihomo: &VerifiedCore,
        xray: Option<&VerifiedCore>,
    ) -> Result<Self> {
        let dir = RunDir::new(root)?;
        let mpath = dir.file("mihomo.json", &compiled.mihomo)?;
        let xpath = compiled
            .xray
            .as_ref()
            .map(|cfg| dir.file("xray.json", cfg))
            .transpose()?;
        // Validate the official pinned binary before releasing the loopback port reservations.
        mihomo.recheck()?;
        let mut validate = OwnedChild::spawn(
            command(mihomo)
                .arg("-t")
                .arg("-d")
                .arg(&dir.0)
                .arg("-f")
                .arg(&mpath),
        )?;
        validate.wait_for_exit(Duration::from_secs(30))?;
        drop(validate);
        if let Some(path) = xpath.as_ref() {
            let xray = xray.ok_or(Error::Missing)?;
            xray.recheck()?;
            let mut validate = OwnedChild::spawn(
                command(xray)
                    .arg("run")
                    .arg("-test")
                    .arg("-config")
                    .arg(path),
            )?;
            validate.wait_for_exit(Duration::from_secs(30))?;
            drop(validate);
        }
        drop(held);
        let bridge = if let Some(path) = xpath.as_ref() {
            let xray = xray.ok_or(Error::Missing)?;
            xray.recheck()?;
            let mut bridge = OwnedChild::spawn(command(xray).arg("run").arg("-config").arg(path))?;
            let start = Instant::now();
            loop {
                if !bridge.running() {
                    return Err(Error::Io);
                }
                if compiled
                    .ports
                    .bridges
                    .values()
                    .all(|p| socks_auth(*p, &compiled.secret).is_ok())
                {
                    break;
                }
                if start.elapsed() > Duration::from_secs(10) {
                    return Err(Error::Io);
                }
                thread::sleep(Duration::from_millis(100));
            }
            Some(bridge)
        } else {
            None
        };
        mihomo.recheck()?;
        let process =
            OwnedChild::spawn(command(mihomo).arg("-d").arg(&dir.0).arg("-f").arg(&mpath))?;
        let client = Client::builder()
            .no_proxy()
            .redirect(Policy::none())
            .connect_timeout(Duration::from_millis(500))
            .timeout(Duration::from_secs(2))
            .build()
            .map_err(|_| Error::Io)?;
        let allowed = compiled.mihomo["proxy-groups"]
            .as_array()
            .ok_or(Error::Invalid)?
            .iter()
            .map(|v| {
                Ok((
                    v["name"].as_str().ok_or(Error::Invalid)?.to_owned(),
                    v["proxies"]
                        .as_array()
                        .ok_or(Error::Invalid)?
                        .iter()
                        .map(|n| n.as_str().map(str::to_owned).ok_or(Error::Invalid))
                        .collect::<Result<BTreeSet<_>>>()?,
                ))
            })
            .collect::<Result<BTreeMap<_, _>>>()?;
        let mut session = Self {
            mihomo: process,
            xray: bridge,
            _dir: dir,
            compiled,
            client,
            allowed,
            system: None,
        };
        let start = Instant::now();
        loop {
            if !session.running() {
                return Err(Error::Io);
            }
            if session.confirm_isolated().is_ok() {
                break;
            }
            if start.elapsed() > Duration::from_secs(12) {
                return Err(Error::Io);
            }
            thread::sleep(Duration::from_millis(100));
        }
        fs::remove_file(mpath).map_err(|_| Error::Io)?;
        if let Some(p) = xpath {
            fs::remove_file(p).map_err(|_| Error::Io)?;
        }
        Ok(session)
    }
    fn owned_pids(&self) -> Vec<u32> {
        let mut p = vec![self.mihomo.child.id()];
        if let Some(x) = &self.xray {
            p.push(x.child.id());
        }
        p
    }
    /// A user-confirmed plan is an opaque capability. Re-read Windows before
    /// and after isolated bootstrap. No TUN activation on any other platform.
    pub fn start_tun(
        plan: crate::tun::AuthorizedTun,
        root: &Path,
        mihomo: &VerifiedCore,
        xray: Option<&VerifiedCore>,
    ) -> Result<Self> {
        Self::start_tun_detailed(plan, root, mihomo, xray).map_err(|failure| failure.error)
    }
    /// A fixed diagnostic stage and observation category distinguish stale
    /// preparation, bootstrap, real capture failure and uncertain rollback.
    /// No raw route, endpoint, path or core output is included.
    pub fn start_tun_detailed(
        plan: crate::tun::AuthorizedTun,
        root: &Path,
        mihomo: &VerifiedCore,
        xray: Option<&VerifiedCore>,
    ) -> std::result::Result<Self, TunStartFailure> {
        use crate::windows_network::Observation;
        use TunStartStage::*;
        let fail = |stage, error| TunStartFailure { stage, error, observation: None, capture_ms: None, rollback_confirmed: None, original_stage: None, original_error: None };
        if !cfg!(windows) {
            return Err(fail(Preflight, Error::Platform));
        }
        plan.fresh(&[]).map_err(|e| fail(Preflight, e))?;
        let dir = crate::safe_fs::DirectoryLock::open(root).map_err(|e| fail(RecoveryMarker, e))?;
        let marker = dir.path.join("tun-recovery.json");
        match crate::safe_fs::plain_file(&marker) {
            Err(Error::Missing) => (),
            // A previous stop may have encountered a Windows topology change and
            // deliberately retained its marker. Reconcile only through the same
            // residue checks as explicit recovery; never change foreign networking.
            Ok(_) => recover_marker(root).map_err(|e| fail(RecoveryMarker, e))?,
            Err(e) => return Err(fail(RecoveryMarker, e)),
        }
        let (ports, held) = reserve_ports(&plan.plan.state).map_err(|e| fail(Compile, e))?;
        let secret = format!(
            "{}{}",
            uuid::Uuid::new_v4().simple(),
            uuid::Uuid::new_v4().simple()
        );
        let device = format!(
            "SmartRoute-{}",
            &uuid::Uuid::new_v4().simple().to_string()[..8]
        );
        let compiled = crate::tun::compile(&plan, ports, secret, &device, xray)
            .map_err(|e| fail(Compile, e))?;
        let mut session = Self::start_compiled(compiled, held, root, mihomo, xray)
            .map_err(|e| fail(CoreBootstrap, e))?;
        let actual = session.api(Method::GET, "/proxies", None)
            .map_err(|e| fail(RouteSelection, e))?;
        for (g, wanted) in &plan.plan.routes.selected {
            if actual["proxies"][format!("SR-{g}")]["now"].as_str() != Some(wanted) {
                return Err(fail(RouteSelection, Error::Conflict));
            }
        }
        // Use the last verified pre-activation topology for ownership and
        // rollback. The original review remains authoritative via fresh().
        // A dormant adapter may disappear during bootstrap; do not treat its
        // old nonpersistent Windows index as a live preexisting interface.
        let before_activation = plan.fresh(&session.owned_pids())
            .map_err(|e| fail(PostBootstrapPreflight, e))?;
        let marker_data=serde_json::to_vec(&json!({"version":1,"device":device,"session":uuid::Uuid::new_v4().simple().to_string()}))
            .map_err(|_| fail(RecoveryMarker, Error::Invalid))?;
        let mut file = OpenOptions::new()
            .create_new(true)
            .write(true)
            .open(&marker)
            .map_err(|_| fail(RecoveryMarker, Error::Recovery))?;
        file.write_all(&marker_data)
            .and_then(|_| file.sync_all())
            .map_err(|_| fail(RecoveryMarker, Error::Recovery))?;
        drop(file);
        session.system = Some(SystemRun {
            before: before_activation,
            device: device.clone(),
            allow_new_local_dns: plan.allow_new_local_dns,
            marker,
            marker_data,
        });
        let mut tun = session.compiled.mihomo["tun"].clone();
        tun["enable"] = json!(true);
        let result = (|| {
            session.api_with_timeout(
                Method::PATCH,
                "/configs",
                Some(json!({"tun":tun})),
                Duration::from_secs(12),
            ).map_err(|e| fail(EnableTun, e))?;
            let actual = session.api(Method::GET, "/configs", None)
                .map_err(|e| fail(EnableTun, e))?;
            if actual.pointer("/tun/enable").and_then(Value::as_bool) != Some(true)
                || actual.pointer("/tun/device").and_then(Value::as_str) != Some(device.as_str())
            {
                return Err(fail(EnableTun, Error::Conflict));
            }
            let start = Instant::now();
            loop {
                if !session.running() {
                    return Err(TunStartFailure {
                        capture_ms: Some(start.elapsed().as_millis().min(u64::MAX as u128) as u64),
                        ..fail(CaptureObservation, Error::Io)
                    });
                }
                let observation = session.system_observation();
                if observation == Observation::Ready {
                    return Ok(());
                }
                if start.elapsed() > Duration::from_secs(8) {
                    return Err(TunStartFailure {
                        stage: CaptureObservation,
                        error: Error::Conflict,
                        observation: Some(observation),
                        capture_ms: Some(start.elapsed().as_millis().min(u64::MAX as u128) as u64),
                        ..fail(CaptureObservation, Error::Conflict)
                    });
                }
                thread::sleep(Duration::from_millis(250));
            }
        })();
        if let Err(failure) = result {
            if session.stop_system().is_err() {
                return Err(TunStartFailure {
                    stage: Rollback,
                    error: Error::Recovery,
                    rollback_confirmed: Some(false),
                    original_stage: Some(failure.stage),
                    original_error: Some(failure.error),
                    ..failure
                });
            }
            return Err(TunStartFailure { rollback_confirmed: Some(true), ..failure });
        }
        Ok(session)
    }
    pub fn system_active(&self) -> bool {
        self.system.is_some()
    }
    pub fn system_observation(&self) -> crate::windows_network::Observation {
        use crate::windows_network::{self, Observation};
        let Some(s) = &self.system else {
            return Observation::NotRestored;
        };
        match windows_network::read_snapshot(&self.owned_pids()) {
            Ok(after) => {
                windows_network::observed_tun(&s.before, &after, &s.device, s.allow_new_local_dns)
            }
            Err(_) => Observation::ForeignConflict,
        }
    }
    /// Network diagnostics during TUN must project out independently verified
    /// owned capture, not report our own adapter as a foreign VPN.
    pub fn system_readiness(&self) -> Result<crate::windows_network::Readiness> {
        use crate::windows_network;
        let s = self.system.as_ref().ok_or(Error::Conflict)?;
        let after = windows_network::read_snapshot(&self.owned_pids())?;
        windows_network::active_readiness(&s.before, &after, &s.device, s.allow_new_local_dns)
    }
    fn stop_system(&mut self) -> Result<()> {
        use crate::windows_network::{self, Observation};
        let Some(s) = self.system.take() else {
            return Ok(());
        };
        // Request cleanup before forcibly closing only the owned processes.
        if self.mihomo.running() {
            let _ = self.api_with_timeout(
                Method::PATCH,
                "/configs",
                Some(json!({"tun":{"enable":false}})),
                Duration::from_secs(10),
            );
        }
        let _ = self.mihomo.child.kill();
        let _ = self.mihomo.child.wait();
        if let Some(x) = self.xray.as_mut() {
            let _ = x.child.kill();
            let _ = x.child.wait();
        }
        let start = Instant::now();
        loop {
            if let Ok(after) = windows_network::read_snapshot(&[]) {
                if windows_network::observed_restored(&s.before, &after, &s.device)
                    == Observation::Ready
                {
                    let parent = s.marker.parent().ok_or(Error::Recovery)?;
                    let _guard =
                        crate::safe_fs::DirectoryLock::open(parent).map_err(|_| Error::Recovery)?;
                    let mut f =
                        crate::safe_fs::lock_file(&s.marker).map_err(|_| Error::Recovery)?;
                    let mut data = vec![];
                    (&mut f)
                        .take(4097)
                        .read_to_end(&mut data)
                        .map_err(|_| Error::Recovery)?;
                    if data != s.marker_data {
                        return Err(Error::Recovery);
                    }
                    drop(f);
                    fs::remove_file(&s.marker).map_err(|_| Error::Recovery)?;
                    return Ok(());
                }
            }
            if start.elapsed() > Duration::from_secs(6) {
                return Err(Error::Recovery);
            }
            thread::sleep(Duration::from_millis(250));
        }
    }
    pub fn stop(mut self) -> Result<()> {
        self.stop_system()
    }
    pub fn running(&mut self) -> bool {
        self.mihomo.running() && self.xray.as_mut().is_none_or(OwnedChild::running)
    }
    fn api(&self, method: Method, path: &str, body: Option<Value>) -> Result<Value> {
        self.api_with_timeout(method, path, body, Duration::from_secs(2))
    }
    fn api_with_timeout(
        &self,
        method: Method,
        path: &str,
        body: Option<Value>,
        timeout: Duration,
    ) -> Result<Value> {
        let url = format!(
            "http://127.0.0.1:{}{}",
            self.compiled.ports.controller, path
        );
        let mut req = self
            .client
            .request(method, &url)
            .timeout(timeout)
            .bearer_auth(&self.compiled.secret);
        if let Some(v) = body {
            req = req.json(&v)
        }
        let r = req.send().map_err(|_| Error::Io)?;
        if !r.status().is_success() {
            return Err(Error::Io);
        }
        let mut raw = Vec::new();
        r.take(3_000_001)
            .read_to_end(&mut raw)
            .map_err(|_| Error::Io)?;
        if raw.len() > 3_000_000 {
            return Err(Error::Limit);
        }
        if raw.is_empty() {
            Ok(Value::Null)
        } else {
            serde_json::from_slice(&raw).map_err(|_| Error::Invalid)
        }
    }
    fn confirm_isolated(&self) -> Result<()> {
        let v = self.api(Method::GET, "/version", None)?;
        let c = self.api(Method::GET, "/configs", None)?;
        if v["meta"] != true
            || c["mixed-port"].as_u64() != Some(self.compiled.ports.mixed as u64)
            || c.pointer("/tun/enable").and_then(Value::as_bool) != Some(false)
        {
            return Err(Error::Insecure);
        }
        for p in std::iter::once(self.compiled.ports.mixed)
            .chain(self.compiled.ports.probes.iter().copied())
        {
            TcpStream::connect_timeout(&local(p), Duration::from_millis(300))
                .map_err(|_| Error::Io)?;
        }
        Ok(())
    }
    pub fn select(&mut self, group: &str, node: &str) -> Result<()> {
        if !self.running() || !crate::state::known_group(group) {
            return Err(Error::Invalid);
        }
        let name = format!("SR-{group}");
        if !self.allowed.get(&name).is_some_and(|s| s.contains(node)) {
            return Err(Error::Unsupported);
        }
        let path = format!("/proxies/{name}");
        self.api(Method::PUT, &path, Some(json!({"name":node})))?;
        if self.api(Method::GET, &path, None)?["now"].as_str() != Some(node) {
            return Err(Error::Conflict);
        }
        Ok(())
    }
    pub fn selected(&self, group: &str) -> Result<String> {
        if !crate::state::known_group(group) {
            return Err(Error::Invalid);
        }
        self.api(Method::GET, &format!("/proxies/SR-{group}"), None)?["now"]
            .as_str()
            .map(str::to_owned)
            .ok_or(Error::Invalid)
    }
    /// Check only a preset's explicitly allowed route through a dedicated
    /// authenticated probe selector. Production selectors are never changed.
    pub fn probe_preset(
        &mut self,
        group: &str,
        node: &str,
        timeout: Duration,
    ) -> crate::policy::Probe {
        use crate::probe::outcome;
        let Some(preset) = crate::state::presets().iter().find(|p| p.0 == group) else {
            return outcome("error", "invalid_target", None, None);
        };
        let production = format!("SR-{group}");
        if node == "REJECT"
            || !self
                .allowed
                .get(&production)
                .is_some_and(|s| s.contains(node))
            || !self.running()
        {
            return outcome("error", "probe_selector_failed", None, None);
        }
        self.probe_target(node, &preset.2, &preset.3, timeout)
    }
    /// Explicit user-requested/batch diagnostic. Unlike probe_preset,
    /// Gemini Web uses a bounded longer response-header budget because
    /// a legitimate HTTPS header response can exceed the default 5s.
    /// No production selectors are changed.
    pub fn probe_preset_diagnostic(&mut self, group: &str, node: &str, timeout: Duration) -> crate::policy::Probe {
        self.probe_preset(group, node, diagnostic_probe_timeout(group, timeout))
    }
    /// Documented Gemini API read-only metadata endpoint, without an API
    /// key or account credentials. Independent manual evidence only;
    /// do not record into route health history or infer generation access.
    pub fn probe_gemini_api(&mut self, node: &str, timeout: Duration) -> crate::policy::Probe {
        if node == "REJECT" || !self.running()
            || !self.allowed.get("SR-gemini").is_some_and(|s| s.contains(node))
        {
            return crate::probe::outcome("error", "probe_selector_failed", None, None);
        }
        self.probe_target(
            node,
            "https://generativelanguage.googleapis.com/v1beta/models",
            "200",
            diagnostic_probe_timeout("gemini", timeout),
        )
    }
    /// An independent anonymous API check must never upgrade a restricted
    /// Claude Web response into available. Only used for manual diagnostics.
    pub fn probe_anthropic_api(&mut self, node: &str, timeout: Duration) -> crate::policy::Probe {
        if node == "REJECT" || !self.running()
            || !self.allowed.get("SR-anthropic").is_some_and(|s| s.contains(node))
        {
            return crate::probe::outcome("error", "probe_selector_failed", None, None);
        }
        self.probe_target(node, "https://api.anthropic.com/v1/models", "401", timeout)
    }
    /// Service-specific ChatGPT region check. Only explicit country evidence
    /// matters; this undocumented endpoint must never replace the generic
    /// website check when unavailable or when its response changes.
    pub fn probe_chatgpt_region(&mut self, node: &str, timeout: Duration) -> crate::policy::Probe {
        if node == "REJECT" || !self.running()
            || !self.allowed.get("SR-chatgpt").is_some_and(|s| s.contains(node))
        { return crate::probe::outcome("error", "probe_selector_failed", None, None); }
        self.probe_target(node, "https://api.openai.com/compliance/cookie_requirements", "200", timeout)
    }
    /// Get best-effort IP country using a dedicated authenticated probe selector.
    /// This does not read or change the production selector or store a raw IP.
    pub fn probe_exit_country(&mut self, group: &str, node: &str, timeout: Duration) -> Option<(String, &'static str)> {
        if node == "REJECT" || !self.running()
            || !self.allowed.get(&format!("SR-{group}")).is_some_and(|s| s.contains(node))
        { return None; }
        let port = *self.compiled.ports.probes.first()?;
        let path = "/proxies/SR-probe-0";
        let select = |s: &Self, n: &str| -> Result<()> {
            s.api(Method::PUT, path, Some(json!({"name":n})))?;
            if s.api(Method::GET, path, None)?["now"].as_str() != Some(n) {
                return Err(Error::Conflict);
            }
            Ok(())
        };
        select(self, "REJECT").ok()?;
        if select(self, node).is_err() {
            let _ = select(self, "REJECT");
            return None;
        }
        // Prefer the service\'s own Cloudflare trace where supported. If it
        // is not available, mark the separate generic IP estimate distinctly.
        let generic = "https://cloudflare.com/cdn-cgi/trace";
        let (target, source) = match group {
            "anthropic" => ("https://claude.ai/cdn-cgi/trace", "Claude Web"),
            "chatgpt" => ("https://chatgpt.com/cdn-cgi/trace", "ChatGPT Web"),
            "openai" => ("https://api.openai.com/cdn-cgi/trace", "OpenAI API"),
            _ => (generic, "Cloudflare"),
        };
        let result = crate::probe::geo_country(port, &self.compiled.secret, target, timeout)
            .map(|code| (code, source))
            .or_else(|| if target != generic {
                crate::probe::geo_country(port, &self.compiled.secret, generic, timeout).map(|code| (code, "Cloudflare"))
            } else { None });
        select(self, "REJECT").ok()?;
        result
    }
    /// Explicit node-only latency/HTTPS test via the fixed default test target.
    /// The isolated authenticated probe selector must contain the node; no
    /// production service selector or route is changed.
    pub fn probe_node(&mut self, node: &str, timeout: Duration) -> crate::policy::Probe {
        use crate::probe::outcome;
        let Some(target) = crate::state::presets().iter().find(|p| p.0 == "default") else {
            return outcome("error", "invalid_target", None, None);
        };
        if matches!(node, "DIRECT" | "REJECT")
            || !self
                .allowed
                .get("SR-probe-0")
                .is_some_and(|s| s.contains(node))
            || !self.running()
        {
            return outcome("error", "probe_selector_failed", None, None);
        }
        self.probe_target(node, &target.2, &target.3, timeout)
    }
    fn probe_target(
        &mut self,
        node: &str,
        url: &str,
        expected: &str,
        timeout: Duration,
    ) -> crate::policy::Probe {
        use crate::probe::{https, outcome};
        let Some(port) = self.compiled.ports.probes.first().copied() else {
            return outcome("error", "probe_slot_unavailable", None, None);
        };
        let path = "/proxies/SR-probe-0";
        let select = |s: &Self, n: &str| -> Result<()> {
            s.api(Method::PUT, path, Some(json!({"name":n})))?;
            if s.api(Method::GET, path, None)?["now"].as_str() != Some(n) {
                return Err(Error::Conflict);
            }
            Ok(())
        };
        // Clear an uncertain previous probe before permitting a new request.
        if select(self, "REJECT").is_err() {
            return outcome("error", "probe_selector_failed", None, None);
        }
        if select(self, node).is_err() {
            let _ = select(self, "REJECT");
            return outcome("error", "probe_selector_failed", None, None);
        }
        let row = https(port, &self.compiled.secret, url, expected, timeout);
        if select(self, "REJECT").is_err() {
            return outcome("error", "probe_selector_failed", None, None);
        }
        row
    }
    pub fn allowed_routes(&self, group: &str) -> Vec<String> {
        self.allowed
            .get(&format!("SR-{group}"))
            .map(|s| s.iter().cloned().collect())
            .unwrap_or_default()
    }
    pub fn selected_routes(&self) -> Vec<(String, String)> {
        crate::state::presets()
            .iter()
            .filter_map(|p| self.selected(&p.0).ok().map(|n| (p.0.clone(), n)))
            .collect()
    }
    pub fn proxy_port(&self) -> u16 {
        self.compiled.ports.mixed
    }
}

/// A user-triggered Gemini diagnostic may need a little more time for
/// response headers than the default background health check. Keep the
/// existing globally validated 2–20s range; do not extend routine probes.
fn diagnostic_probe_timeout(group: &str, requested: Duration) -> Duration {
    if group == "gemini"
        && (Duration::from_secs(2)..=Duration::from_secs(20)).contains(&requested)
    {
        requested.max(Duration::from_secs(12))
    } else {
        requested
    }
}

impl Drop for CoreSession {
    fn drop(&mut self) {
        let _ = self.stop_system();
    }
}

/// Explicit marker recovery after a prior crash. No OS settings are changed;
/// only the native marker is removed when no capture remnants can be observed.
pub fn recover_marker(root: &Path) -> Result<()> {
    use crate::windows_network;
    let dir = crate::safe_fs::DirectoryLock::open(root)?;
    let marker = dir.path.join("tun-recovery.json");
    let f = crate::safe_fs::lock_file(&marker)?;
    let mut b = vec![];
    f.take(4097)
        .read_to_end(&mut b)
        .map_err(|_| Error::Access)?;
    if b.len() > 4096 {
        return Err(Error::Limit);
    }
    let v: Value = serde_json::from_slice(&b).map_err(|_| Error::Invalid)?;
    let name = v["device"].as_str().ok_or(Error::Invalid)?;
    if v["version"] != 1
        || name.len() != 19
        || !name.starts_with("SmartRoute-")
        || !name[11..].bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err(Error::Insecure);
    }
    let snapshot = windows_network::read_snapshot(&[])?;
    if !windows_network::marker_recovery_safe(&snapshot, name) {
        return Err(Error::Recovery);
    }
    let mut f = crate::safe_fs::lock_file(&marker)?;
    let mut now = vec![];
    (&mut f)
        .take(4097)
        .read_to_end(&mut now)
        .map_err(|_| Error::Access)?;
    if now != b {
        return Err(Error::Conflict);
    }
    drop(f);
    fs::remove_file(marker).map_err(|_| Error::Access)
}

#[cfg(test)]
mod diagnostic_timeout_tests {
    use super::*;
    #[test]
    fn only_explicit_gemini_diagnostic_uses_extended_valid_budget() {
        assert_eq!(diagnostic_probe_timeout("gemini", Duration::from_secs(5)), Duration::from_secs(12));
        assert_eq!(diagnostic_probe_timeout("gemini", Duration::from_secs(15)), Duration::from_secs(15));
        assert_eq!(diagnostic_probe_timeout("gemini", Duration::from_secs(20)), Duration::from_secs(20));
        assert_eq!(diagnostic_probe_timeout("chatgpt", Duration::from_secs(5)), Duration::from_secs(5));
        assert_eq!(diagnostic_probe_timeout("github", Duration::from_secs(5)), Duration::from_secs(5));
        // Invalid inputs stay invalid at the existing https validation.
        assert_eq!(diagnostic_probe_timeout("gemini", Duration::from_secs(1)), Duration::from_secs(1));
        assert_eq!(diagnostic_probe_timeout("gemini", Duration::from_secs(21)), Duration::from_secs(21));
    }
}
