use std::{
    ffi::OsString,
    num::{NonZeroU32, NonZeroUsize},
    os::unix::ffi::OsStrExt,
    path::PathBuf,
    sync::atomic::AtomicU32,
};

use derive_more::{AsRef, Deref};
use nix::sys::fanotify::Response;
use serde::Deserialize;
use tokio::sync::Semaphore;

#[derive(Deref, AsRef)]
pub struct AbsoluteDirPath(
    #[deref(forward)]
    #[as_ref(forward)]
    OsString,
);

impl<'de> Deserialize<'de> for AbsoluteDirPath {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let path = PathBuf::deserialize(deserializer)?;
        if !path.is_absolute() {
            return Err(serde::de::Error::custom(format!(
                "Path must be absolute: {}",
                path.display()
            )));
        }
        let mut s = path.into_os_string();
        if !s.as_bytes().ends_with(b"/") {
            s.push("/");
        }
        Ok(Self(s))
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct Setting {
    #[serde(default = "socket_path")]
    pub socket_path: PathBuf,
    #[serde(default = "pid_path")]
    pub pid_path: PathBuf,
    #[serde(default = "max_connection")]
    pub max_connection: NonZeroUsize,
    pub directories: Vec<AbsoluteDirPath>,
    #[serde(default)]
    pub exclude_directories: Vec<AbsoluteDirPath>,
    #[serde(default)]
    pub deny_on_error: bool,
    #[serde(default)]
    pub exclude_uids: Vec<u32>,
    #[serde(default = "timeout_ms")]
    pub timeout_ms: NonZeroU32,
}

// RH系だと違ったりするらしい
fn socket_path() -> PathBuf {
    "/run/clamav/clamd.ctl".into()
}
fn pid_path() -> PathBuf {
    "/run/clamav/clamd.pid".into()
}

fn max_connection() -> NonZeroUsize {
    NonZeroUsize::new(20).unwrap()
}

fn timeout_ms() -> NonZeroU32 {
    NonZeroU32::new(5000).unwrap()
}

#[derive(clap::Parser)]
pub struct Args {
    pub config: PathBuf,
}

pub struct Config {
    pub timeout_ms: NonZeroU32,
    pub uids: Vec<u32>,
    pub my_pid: u32,
    pub clamd_pid: AtomicU32,
    pub dirs: Vec<AbsoluteDirPath>,
    pub ex_dirs: Vec<AbsoluteDirPath>,
    pub res_on_error: Response,
    pub semaphore: Semaphore,
    pub socket_path: PathBuf,
}
