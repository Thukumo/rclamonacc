use nix::sys::socket::{ControlMessage, MsgFlags, sendmsg};
use std::{
    io::{self, IoSlice},
    os::fd::{AsRawFd as _, BorrowedFd},
    sync::Arc,
};
use tokio::{
    io::{AsyncBufReadExt as _, AsyncWriteExt as _, BufReader},
    net::UnixStream,
    time::Instant,
};

use crate::config;

async fn send_fildes(
    stream: &mut tokio::net::UnixStream,
    fd_to_scan: std::os::fd::BorrowedFd<'_>,
) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let iov = [IoSlice::new(&[0u8; 1])];
    let fd = [fd_to_scan.as_raw_fd()];
    let cmsg = [ControlMessage::ScmRights(&fd)];
    stream.writable().await?;

    stream.write_all(b"zFILDES\0").await?;
    stream.flush().await?;

    loop {
        stream.writable().await?;
        match stream.try_io(tokio::io::Interest::WRITABLE, || {
            sendmsg::<()>(stream.as_raw_fd(), &iov, &cmsg, MsgFlags::empty(), None)
                .map_err(std::convert::Into::into)
        }) {
            Ok(_) => break,
            Err(ref e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e.into()),
        }
    }

    Ok(())
}

async fn read_response(
    stream: &mut tokio::net::UnixStream,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut buf = Vec::new();
    BufReader::new(stream).read_until(b'\0', &mut buf).await?;
    if buf.last() == Some(&0) {
        buf.pop();
    }
    Ok(String::from_utf8(buf)?)
}

#[derive(Debug)]
pub enum ScanError {
    Io(String),
    Timeout(&'static str),
}

pub async fn scan(
    cfg: Arc<config::Config>,
    fd: BorrowedFd<'_>,
    deadline: Instant,
) -> Result<String, ScanError> {
    let mut conn = tokio::time::timeout_at(deadline, UnixStream::connect(&cfg.socket_path))
        .await
        .map_err(|_| ScanError::Timeout("Connection"))?
        .map_err(|e| ScanError::Io(format!("Connection: {e:?}")))?;
    tokio::time::timeout_at(deadline, send_fildes(&mut conn, fd))
        .await
        .map_err(|_| ScanError::Timeout("Send"))?
        .map_err(|e| ScanError::Io(format!("Send: {e:?}")))?;

    tokio::time::timeout_at(deadline, read_response(&mut conn))
        .await
        .map_err(|_| ScanError::Timeout("Read"))?
        .map_err(|e| ScanError::Io(format!("Read Error: {e:?}")))
}
