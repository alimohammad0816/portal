//! D-Bus over a named pipe: zbus speaks to anything that can be split into
//! a reader and a writer, but only brings Unix and TCP sockets itself.

use std::io;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::{AsRawHandle, IntoRawHandle};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::io::{ReadHalf as Reader, WriteHalf as Writer};
use tokio::net::windows::named_pipe::NamedPipeClient;
use windows_sys::Win32::Foundation::{ERROR_PIPE_BUSY, LocalFree};
use windows_sys::Win32::Security::Authorization::{GetSecurityInfo, SE_KERNEL_OBJECT};
use windows_sys::Win32::Security::{
    IsWellKnownSid, OWNER_SECURITY_INFORMATION, PSECURITY_DESCRIPTOR, PSID,
    WinBuiltinAdministratorsSid, WinLocalSystemSid,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_OVERLAPPED, FILE_GENERIC_READ, FILE_WRITE_ATTRIBUTES, FILE_WRITE_DATA, FILE_WRITE_EA,
    SECURITY_IDENTIFICATION,
};
use zbus::connection::socket::{self, ReadHalf, Split, WriteHalf};

/// What clients may do with the pipe. More would let them play the daemon:
/// the right to append is the right to open another server's end.
pub const CLIENT_ACCESS: u32 =
    FILE_GENERIC_READ | FILE_WRITE_DATA | FILE_WRITE_ATTRIBUTES | FILE_WRITE_EA;

/// One end of a pipe, ready for zbus.
#[derive(Debug)]
pub struct Socket<S> {
    pub stream: S,
    /// A byte the daemon already took from it: Windows only says who's
    /// calling once they've said something.
    pub first: Option<u8>,
}

#[derive(Debug)]
pub struct Receiver<S>(Reader<S>, Option<u8>);
#[derive(Debug)]
pub struct Sender<S>(Writer<S>);

pub trait Stream: AsyncRead + AsyncWrite + std::fmt::Debug + Send + Sync + Unpin + 'static {}
impl<S: AsyncRead + AsyncWrite + std::fmt::Debug + Send + Sync + Unpin + 'static> Stream for S {}

impl<S: Stream> socket::Socket for Socket<S> {
    type ReadHalf = Receiver<S>;
    type WriteHalf = Sender<S>;

    fn split(self) -> Split<Receiver<S>, Sender<S>> {
        let (r, w) = tokio::io::split(self.stream);
        Split::new(Receiver(r, self.first), Sender(w))
    }
}

#[async_trait::async_trait]
impl<S: Stream> ReadHalf for Receiver<S> {
    async fn recvmsg(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        if let (Some(b), false) = (self.1, buf.is_empty()) {
            self.1 = None;
            buf[0] = b;
            return Ok(1);
        }
        self.0.read(buf).await
    }

    /// The daemon asks Windows who opened the pipe instead.
    fn auth_mechanism(&self) -> zbus::AuthMechanism {
        zbus::AuthMechanism::Anonymous
    }
}

#[async_trait::async_trait]
impl<S: Stream> WriteHalf for Sender<S> {
    // The macro that rewrites async methods still sees the parameter that's
    // left out here.
    async fn sendmsg(
        &mut self,
        buf: &[u8],
        #[cfg(unix)] _fds: &[std::os::fd::BorrowedFd<'_>],
    ) -> io::Result<usize> {
        self.0.write(buf).await
    }

    async fn close(&mut self) -> io::Result<()> {
        self.0.shutdown().await
    }
}

/// Open the daemon's pipe. Passwords travel over it, so unless it's a
/// development one, the system must be on the other end. That end may ask
/// who we are, not act as us.
pub async fn open(name: &str, check: bool) -> io::Result<NamedPipeClient> {
    let mut tries = 0;
    let file = loop {
        let opened = std::fs::OpenOptions::new()
            .access_mode(CLIENT_ACCESS)
            .custom_flags(FILE_FLAG_OVERLAPPED)
            .security_qos_flags(SECURITY_IDENTIFICATION)
            .open(name);
        match opened {
            Ok(f) => break f,
            // Every instance is taken; the daemon opens another at once.
            Err(e) if e.raw_os_error() == Some(ERROR_PIPE_BUSY as i32) && tries < 40 => {
                tries += 1;
                tokio::time::sleep(Duration::from_millis(50)).await;
            }
            Err(e) => return Err(e),
        }
    };
    // SAFETY: the handle is a pipe's, opened for overlapped use, and ours
    // to give away.
    let pipe = unsafe { NamedPipeClient::from_raw_handle(file.into_raw_handle()) }?;
    if check && !owned_by_system(&pipe)? {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "another program answers in place of Portal's service",
        ));
    }
    Ok(pipe)
}

fn owned_by_system(pipe: &NamedPipeClient) -> io::Result<bool> {
    let mut owner: PSID = std::ptr::null_mut();
    let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
    // SAFETY: the handle is open; `owner` points into `sd`, which is freed
    // after its last use.
    unsafe {
        let e = GetSecurityInfo(
            pipe.as_raw_handle(),
            SE_KERNEL_OBJECT,
            OWNER_SECURITY_INFORMATION,
            &mut owner,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            &mut sd,
        );
        if e != 0 {
            return Err(io::Error::from_raw_os_error(e as i32));
        }
        let ok = IsWellKnownSid(owner, WinLocalSystemSid) != 0
            || IsWellKnownSid(owner, WinBuiltinAdministratorsSid) != 0;
        LocalFree(sd);
        Ok(ok)
    }
}
