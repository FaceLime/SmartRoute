//! Native SmartRoute backend. No network or Windows changes during configuration validation.
pub mod policy;
pub mod state;
pub mod subscription;
pub mod vault;

#[derive(Clone, Copy, PartialEq, Eq, Debug, serde::Serialize, serde::Deserialize)]
pub enum Error {
    Invalid,
    Unsupported,
    Insecure,
    Limit,
    Missing,
    Access,
    Platform,
    Io,
    Conflict,
    Recovery,
}
impl std::fmt::Display for Error {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Invalid => "invalid configuration",
            Self::Unsupported => "unsupported configuration",
            Self::Insecure => "unsafe configuration",
            Self::Limit => "input limit exceeded",
            Self::Missing => "data missing",
            Self::Access => "data inaccessible",
            Self::Platform => "platform not supported",
            Self::Io => "I/O failed",
            Self::Conflict => "conflicting state",
            Self::Recovery => "network restoration not confirmed",
        })
    }
}
impl std::error::Error for Error {}
pub type Result<T> = std::result::Result<T, Error>;

pub mod xray;

pub mod config;

pub mod runtime;

pub mod core_store;
mod safe_fs;

pub mod probe;

pub mod windows_network;

pub mod hybrid;

pub mod tun;

pub mod elevation;

pub mod history;

pub mod apps;

pub mod update;
