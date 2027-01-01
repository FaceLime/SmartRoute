//! Single owner with private inherited pipes. No local listening socket, bearer
//! token in argv, persistent plaintext state, or arbitrary executable command.
use crate::worker::{Command, Event};
use serde::{de::DeserializeOwned, Deserialize, Serialize};
use smartroute_native::{
    state::State,
    update::{Preference, Version, OWNER_API, PROTOCOL},
    Error, Result,
};
use std::{
    io::{Read, Write},
    path::Path,
    sync::{
        mpsc::{self, Receiver, Sender, SyncSender},
        Arc, Mutex,
    },
    thread,
    time::Duration,
};
pub const VERSION: Version = Version(0, 3, 5);
const MAX_FRAME: usize = smartroute_native::state::VAULT_LIMIT + 1024 * 1024;
#[derive(Serialize, Deserialize)]
pub struct Hello {
    pub revision: u64,
    pub protocol: u32,
    pub owner_api: u32,
    pub nonce: String,
    pub version: Version,
    pub state: State,
    pub status: String,
    pub running: bool,
    pub busy: bool,
    pub tun: bool,
    pub pending: bool,
    pub admin: bool,
    #[serde(default)]
    pub full_update: bool,
}
#[derive(Serialize, Deserialize)]
pub enum Request {
    Ready(String, Version),
    Shown(String),
    Quiesced(String),
    Work(Command),
    Save(u64, u64, State),
    Elevation(bool),
    CheckUpdate,
    ApplyUpdate(Version, Preference),
    ApplyPreview(Version, String),
    Close,
}
#[derive(Serialize, Deserialize)]
pub enum Response {
    Hello(Hello),
    Activate,
    Event(Event),
    Saved(u64, Result<u64>),
}
fn write_frame<W: Write, T: Serialize>(out: &mut W, v: &T) -> Result<()> {
    let b = serde_json::to_vec(v).map_err(|_| Error::Invalid)?;
    if b.is_empty() || b.len() > MAX_FRAME {
        return Err(Error::Limit);
    }
    out.write_all(&(b.len() as u32).to_le_bytes())
        .and_then(|_| out.write_all(&b))
        .and_then(|_| out.flush())
        .map_err(|_| Error::Io)
}
fn read_frame<R: Read, T: DeserializeOwned>(input: &mut R) -> Result<T> {
    let mut length = [0u8; 4];
    input.read_exact(&mut length).map_err(|_| Error::Io)?;
    let n = u32::from_le_bytes(length) as usize;
    if n == 0 || n > MAX_FRAME {
        return Err(Error::Limit);
    }
    let mut buf = vec![0; n];
    input.read_exact(&mut buf).map_err(|_| Error::Io)?;
    serde_json::from_slice(&buf).map_err(|_| Error::Invalid)
}
#[derive(Clone)]
pub struct Client {
    out: SyncSender<Request>,
    seq: Arc<std::sync::atomic::AtomicU64>,
    revision: Arc<std::sync::atomic::AtomicU64>,
    saved: Arc<Mutex<Receiver<(u64, Result<u64>)>>>,
}
impl Client {
    pub fn send(&self, r: Request) -> Result<()> {
        self.out.try_send(r).map_err(|_| Error::Conflict)
    }
    pub fn adopt(&self, rev: u64) {
        self.revision
            .store(rev, std::sync::atomic::Ordering::Release);
    }
    pub fn save(&self, state: &State) -> Result<()> {
        use std::sync::atomic::Ordering;
        state.validate()?;
        let id = self.seq.fetch_add(1, Ordering::Relaxed);
        let replies = self.saved.lock().map_err(|_| Error::Io)?;
        self.send(Request::Save(
            id,
            self.revision.load(Ordering::Acquire),
            state.clone(),
        ))?;
        let start = std::time::Instant::now();
        loop {
            let time = Duration::from_secs(8)
                .checked_sub(start.elapsed())
                .ok_or(Error::Io)?;
            let (rid, res) = replies.recv_timeout(time).map_err(|_| Error::Io)?;
            if rid == id {
                let rev = res?;
                self.revision.store(rev, Ordering::Release);
                return Ok(());
            }
            if rid > id {
                return Err(Error::Conflict);
            }
        }
    }
}
pub struct ChildConnection {
    pub client: Client,
    pub events: Receiver<Event>,
    pub commands: Sender<Command>,
    pub hello: Hello,
    activated: Receiver<()>,
}
impl ChildConnection {
    pub fn connect() -> Result<Self> {
        let mut input = std::io::stdin();
        let Response::Hello(hello) = read_frame::<_, Response>(&mut input)? else {
            return Err(Error::Insecure);
        };
        if hello.protocol != PROTOCOL
            || hello.owner_api != OWNER_API
            || hello.version != VERSION
            || hello.nonce.len() != 32
            || !hello.nonce.bytes().all(|b| b.is_ascii_hexdigit())
        {
            return Err(Error::Insecure);
        }
        hello.state.validate()?;
        let (out, requests) = mpsc::sync_channel::<Request>(8);
        let (evtx, events) = mpsc::channel();
        let (replytx, replies) = mpsc::sync_channel(8);
        let (active, activated) = mpsc::sync_channel(1);
        thread::spawn(move || {
            let mut stdout = std::io::stdout();
            for req in requests {
                if write_frame(&mut stdout, &req).is_err() {
                    break;
                }
            }
        });
        thread::spawn(move || loop {
            match read_frame::<_, Response>(&mut input) {
                Ok(Response::Event(e)) => {
                    if evtx.send(e).is_err() {
                        break;
                    }
                }
                Ok(Response::Saved(id, res)) => {
                    if replytx.try_send((id, res)).is_err() {
                        break;
                    }
                }
                Ok(Response::Activate) => {
                    if active.try_send(()).is_err() {
                        break;
                    }
                }
                _ => {
                    let _ = evtx.send(Event::OwnerGone);
                    break;
                }
            }
        });
        let client = Client {
            out,
            seq: Arc::new(std::sync::atomic::AtomicU64::new(1)),
            revision: Arc::new(std::sync::atomic::AtomicU64::new(hello.revision)),
            saved: Arc::new(Mutex::new(replies)),
        };
        let (commands, cmdrx) = mpsc::channel();
        let writer = client.clone();
        thread::spawn(move || {
            for cmd in cmdrx {
                if writer.send(Request::Work(cmd)).is_err() {
                    break;
                }
            }
        });
        Ok(Self {
            client,
            events,
            commands,
            hello,
            activated,
        })
    }
    pub fn ready(&self) -> Result<()> {
        self.client
            .send(Request::Ready(self.hello.nonce.clone(), VERSION))?;
        self.activated
            .recv_timeout(Duration::from_secs(12))
            .map_err(|_| Error::Io)?;
        Ok(())
    }
    pub fn shown(&self) -> Result<()> {
        self.client.send(Request::Shown(self.hello.nonce.clone()))
    }
}
pub struct Peer {
    child: std::process::Child,
    out: SyncSender<Response>,
    pub requests: Receiver<Request>,
}
impl Peer {
    pub fn start(exe: &Path, hello: Hello, smoke: bool) -> Result<Self> {
        use std::process::{Command, Stdio};
        let nonce = hello.nonce.clone();
        let version = hello.version;
        let mut child = Command::new(exe)
            .arg(if smoke {
                "--owned-peer-test"
            } else {
                "--owned-ui"
            })
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .map_err(|_| Error::Io)?;
        let mut input = child.stdout.take().ok_or(Error::Io)?;
        let mut output = child.stdin.take().ok_or(Error::Io)?;
        let (out, responses) = mpsc::sync_channel(16);
        let (reqtx, requests) = mpsc::sync_channel(8);
        thread::spawn(move || {
            for response in responses {
                if write_frame(&mut output, &response).is_err() {
                    break;
                }
            }
        });
        thread::spawn(move || {
            while let Ok(r) = read_frame::<_, Request>(&mut input) {
                if reqtx.send(r).is_err() {
                    break;
                }
            }
        });
        let mut peer = Self {
            child,
            out,
            requests,
        };
        peer.send(Response::Hello(hello))?;
        let ready = peer
            .requests
            .recv_timeout(Duration::from_secs(12))
            .map_err(|_| Error::Io)?;
        if !matches!(ready,Request::Ready(ref n,v) if *n==nonce&&v==version) {
            return Err(Error::Insecure);
        }
        peer.send(Response::Activate)?;
        let shown = peer
            .requests
            .recv_timeout(Duration::from_secs(12))
            .map_err(|_| Error::Io)?;
        if !matches!(shown,Request::Shown(ref n) if *n==nonce) {
            return Err(Error::Insecure);
        }
        if !peer.alive() {
            return Err(Error::Io);
        }
        Ok(peer)
    }
    pub fn send(&self, r: Response) -> Result<()> {
        self.out.try_send(r).map_err(|_| Error::Io)
    }
    pub fn alive(&mut self) -> bool {
        matches!(self.child.try_wait(), Ok(None))
    }
    pub fn retire(&mut self) {
        let _ = self.send(Response::Event(Event::Retire));
        let start = std::time::Instant::now();
        while self.alive() && start.elapsed() < Duration::from_secs(2) {
            thread::sleep(Duration::from_millis(40))
        }
        if self.alive() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
impl Drop for Peer {
    fn drop(&mut self) {
        if self.alive() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn framed_roundtrip_and_limit() {
        let mut b = vec![];
        write_frame(&mut b, &Request::Close).unwrap();
        assert!(matches!(
            read_frame::<_, Request>(&mut &b[..]),
            Ok(Request::Close)
        ));
        assert_eq!(
            read_frame::<_, Request>(&mut &u32::MAX.to_le_bytes()[..]).err(),
            Some(Error::Limit)
        );
        assert!(read_frame::<_, Request>(&mut &[1, 0, 0, 0][..]).is_err());
    }
}
