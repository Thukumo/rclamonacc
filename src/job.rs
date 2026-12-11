use inotify::{EventMask, Inotify, StreamExt as _, WatchMask};
use nix::{
    errno::Errno,
    libc,
    sys::fanotify::{Fanotify, FanotifyResponse, MarkFlags, MaskFlags, Response},
};
use std::{
    fs::{self, read_link, symlink_metadata},
    os::{
        fd::{AsRawFd as _, BorrowedFd},
        unix::{ffi::OsStrExt, fs::MetadataExt},
    },
    path::{Path, PathBuf},
    sync::Arc,
};
use tokio::io::unix::AsyncFd;

use crate::{
    config,
    scan::{self, ScanError},
};

enum JobError {
    Timeout,
    Error,
}

async fn job(fd: BorrowedFd<'_>, cfg: Arc<config::Config>) -> Result<Response, JobError> {
    let deadline =
        tokio::time::Instant::now() + std::time::Duration::from_millis(cfg.timeout_ms.get().into());
    match tokio::time::timeout_at(deadline, cfg.semaphore.acquire()).await {
        Ok(Ok(_permit)) => {
            match scan::scan(cfg.clone(), fd, deadline).await {
                Ok(resp) => {
                    if resp.ends_with("OK") {
                        Ok(Response::FAN_ALLOW)
                    } else if resp.ends_with("FOUND") {
                        // パス出したいかもな
                        println!("Threat detected: {resp}");
                        Ok(Response::FAN_DENY)
                    } else {
                        // ERROR
                        eprintln!("Error Response: {resp}");
                        Err(JobError::Error)
                    }
                }
                Err(e) => Err(match e {
                    ScanError::Timeout(ex) => {
                        eprintln!("Scan timeout: {ex}");
                        JobError::Timeout
                    }
                    ScanError::Io(e) => {
                        eprintln!("Failed to scan: {e}");
                        JobError::Error
                    }
                }),
            }
        }
        Ok(Err(e)) => {
            eprintln!("Failed to acquire semaphore: {e:?}");
            Err(JobError::Error)
        }
        Err(e) => {
            eprintln!("Semaphore timeout: {e:?}");
            Err(JobError::Timeout)
        }
    }
}

enum Status {
    Allowed,
    Ignored,
    Error,
    NeedScan,
}

fn determine_status(cfg: &Arc<config::Config>, fd: BorrowedFd<'_>, pid: u32) -> Status {
    if pid == cfg.clamd_pid.load(std::sync::atomic::Ordering::Relaxed) || pid == cfg.my_pid {
        Status::Allowed
    } else {
        let file_path = match read_link(format!("/proc/self/fd/{}", fd.as_raw_fd())) {
            Ok(path) => path.into_os_string().into_encoded_bytes(),
            Err(e) => {
                eprintln!("Failed to get file path: {e}");
                return Status::Error;
            }
        };

        if cfg.dirs.iter().any(|d| file_path.starts_with(d.as_bytes()))
            && !cfg
                .ex_dirs
                .iter()
                .any(|d| file_path.starts_with(d.as_bytes()))
        {
            // 重めなので可能なら飛ばす
            if cfg.uids.is_empty() {
                Status::NeedScan
            } else {
                match symlink_metadata(format!("/proc/{pid}")) {
                    Ok(metadata) => {
                        if cfg.uids.contains(&metadata.uid()) {
                            Status::Ignored
                        } else {
                            Status::NeedScan
                        }
                    }
                    Err(e) => {
                        eprintln!("lstat failed: {e}");
                        Status::Error
                    }
                }
            }
        } else {
            Status::Ignored
        }
    }
}

pub async fn event_loop(
    fanotify: Fanotify,
    cfg: Arc<config::Config>,
) -> Result<(), Box<dyn std::error::Error>> {
    let fanotify = Arc::new(AsyncFd::new(fanotify)?);

    loop {
        let mut guard = fanotify.readable().await?;
        match guard.get_inner().read_events() {
            Ok(events) => {
                if events.iter().any(|e| e.fd().is_none()) {
                    eprintln!("!! Queue overflowed !!");
                }
                for event in events.into_iter().filter(|e| e.fd().is_some()) {
                    let fd = event.fd().unwrap();

                    match determine_status(&cfg, fd, event.pid().cast_unsigned()) {
                        // IgnoredもIgnoreのしたさがある
                        // Ignoredな場所にあったファイルが監視対象の場所に移動された場合困りそうなので放置している
                        Status::Allowed | Status::Ignored => {
                            if let Err(e) = fanotify
                                .get_ref()
                                .write_response(FanotifyResponse::new(fd, Response::FAN_ALLOW))
                            {
                                eprintln!("Failed to write response(early): {e}");
                            }
                        }
                        Status::Error => {
                            if let Err(e) = fanotify
                                .get_ref()
                                .write_response(FanotifyResponse::new(fd, cfg.res_on_error))
                            {
                                eprintln!("Failed to write response(early): {e}");
                            }
                        }
                        Status::NeedScan => {
                            let cfg = cfg.clone();
                            let fanotify = fanotify.clone();

                            tokio::spawn(async move {
                                let fd = event.fd().unwrap();
                                let response = job(fd, cfg.clone()).await;

                                // 次に書き込みがあるまでOPEN_PERMイベントを通知しない
                                let res = if matches!(response, Ok(Response::FAN_ALLOW)) {
                                    fanotify
                                        .get_ref()
                                        .mark(
                                            MarkFlags::FAN_MARK_ADD
                                                | MarkFlags::FAN_MARK_IGNORED_MASK,
                                            MaskFlags::FAN_OPEN_PERM,
                                            fd,
                                            None::<&Path>,
                                        )
                                        .err()
                                } else {
                                    if matches!(response, Err(JobError::Error)) {
                                        eprintln!(
                                            "Some error occured while processing file: {}",
                                            read_link(format!("/proc/self/fd/{}", fd.as_raw_fd()))
                                                .map_or_else(
                                                    |_| "Unknown file".into(),
                                                    |s| s.display().to_string()
                                                )
                                        );
                                    }
                                    None
                                };

                                if let Err(e) =
                                    fanotify.get_ref().write_response(FanotifyResponse::new(
                                        fd,
                                        response.unwrap_or_else(|e| match e {
                                            JobError::Error => cfg.res_on_error,
                                            JobError::Timeout => Response::FAN_ALLOW,
                                        }),
                                    ))
                                {
                                    eprintln!("{e}");
                                }

                                if let Some(e) = res {
                                    if e == Errno::ENOSPC {
                                        // IGNOREのしすぎ
                                        if let Err(e) = fanotify.get_ref().mark(
                                            MarkFlags::FAN_MARK_FLUSH,
                                            MaskFlags::empty(),
                                            unsafe { BorrowedFd::borrow_raw(libc::AT_FDCWD) },
                                            None::<&Path>,
                                        ) {
                                            eprintln!("Failed to flush mark: {e}");
                                        }
                                    } else {
                                        eprintln!("Falied to add ignored mask: {e}");
                                    }
                                }
                            });
                        }
                    }
                }
                guard.retain_ready();
            }
            Err(e) if e == Errno::EWOULDBLOCK => {
                guard.clear_ready();
            }
            Err(e) => {
                return Err(e.into());
            }
        }
    }
}

pub async fn watch_pid_file(
    path: PathBuf,
    cfg: Arc<config::Config>,
) -> Result<(), Box<dyn std::error::Error>> {
    let dir = path
        .parent()
        .ok_or_else(|| format!("Failed to get parent directory of {}", path.display()))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| format!("Failed to get filename of {}", path.display()))?;

    let inotify = Inotify::init().map_err(|e| format!("Failed to init inotify: {e}"))?;
    inotify
        .watches()
        .add(dir, WatchMask::CLOSE_WRITE | WatchMask::CREATE)
        .map_err(|e| format!("Failed to add inotify watch: {e}"))?;
    let mut buf = [0u8; 4096];
    let mut stream = inotify
        .into_event_stream(&mut buf)
        .map_err(|e| format!("Failed to convert inotify into stream: {e}"))?;

    while let Some(ev) = stream.next().await {
        if let Ok(ev) = ev
            && let Some(name) = ev.name
            && name == file_name
            && (ev.mask.contains(EventMask::CLOSE_WRITE) || ev.mask.contains(EventMask::CREATE))
            && let Ok(s) = fs::read_to_string(&path)
            && let Ok(pid) = s.trim_end().parse::<u32>()
        {
            cfg.clamd_pid
                .store(pid, std::sync::atomic::Ordering::Relaxed);
        }
    }

    Ok(())
}
