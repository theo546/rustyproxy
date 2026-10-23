//! Zero-copy TCP forwarding: socket -> pipe -> socket with `splice(2)`.
//!
//! A direction only holds a pipe while bytes are in flight, so idle connections
//! cost no pipe. Each worker thread keeps a few empty pipes for the next transfers:
//! pooled pipes count against the per-user pipe budget (`fs.pipe-user-pages-soft`,
//! 256 pipes of this size by default) too.

use std::cell::RefCell;
use std::future::poll_fn;
use std::io;
use std::net::Shutdown;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
use std::task::{Context, Poll, ready};

use socket2::SockRef;
use tokio::io::Interest;
use tokio::net::TcpStream;

const PIPE_SIZE: usize = 1 << 18;
const POOL_SIZE: usize = 4;

struct Pipe {
    read: OwnedFd,
    write: OwnedFd,
    /// Past the per-user budget the kernel refuses to grow pipes; such small pipes
    /// are used once rather than kept.
    resized: bool,
}

thread_local! {
    static POOL: RefCell<Vec<Pipe>> = const { RefCell::new(Vec::new()) };
}

impl Pipe {
    fn take() -> io::Result<Self> {
        if let Some(pipe) = POOL.with_borrow_mut(Vec::pop) {
            return Ok(pipe);
        }
        let mut fds = [0; 2];
        // SAFETY: `fds` has room for the two descriptors pipe2 writes.
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: F_SETPIPE_SZ only resizes the pipe we own.
        let size = unsafe { libc::fcntl(fds[1], libc::F_SETPIPE_SZ, PIPE_SIZE as libc::c_int) };
        // SAFETY: pipe2 succeeded, both descriptors are open and owned by nobody else.
        Ok(unsafe {
            Self {
                read: OwnedFd::from_raw_fd(fds[0]),
                write: OwnedFd::from_raw_fd(fds[1]),
                resized: size >= 0,
            }
        })
    }

    /// Only empty pipes may be recycled.
    fn recycle(self) {
        POOL.with_borrow_mut(|pool| {
            if self.resized && pool.len() < POOL_SIZE {
                pool.push(self);
            }
        });
    }
}

fn splice(from: RawFd, to: RawFd, len: usize) -> io::Result<usize> {
    // SAFETY: both descriptors stay open for the call; offsets must be null for
    // sockets and pipes.
    let n = unsafe {
        libc::splice(
            from,
            ptr::null_mut(),
            to,
            ptr::null_mut(),
            len,
            libc::SPLICE_F_NONBLOCK,
        )
    };
    usize::try_from(n).map_err(|_| io::Error::last_os_error())
}

#[derive(Default)]
struct Half {
    /// Pipe holding bytes read but not written yet, with their count.
    buffered: Option<(Pipe, usize)>,
    eof: bool,
    bytes: u64,
}

impl Half {
    fn poll(
        &mut self,
        cx: &mut Context<'_>,
        from: &TcpStream,
        to: &TcpStream,
        counter: Option<&AtomicU64>,
    ) -> Poll<io::Result<()>> {
        loop {
            if let Some((pipe, pending)) = &mut self.buffered {
                ready!(to.poll_write_ready(cx))?;
                let fd = pipe.read.as_raw_fd();
                match to.try_io(Interest::WRITABLE, || splice(fd, to.as_raw_fd(), *pending)) {
                    Ok(n) => {
                        *pending -= n;
                        self.bytes += n as u64;
                        if let Some(counter) = counter {
                            counter.fetch_add(n as u64, Relaxed);
                        }
                        if let Some((pipe, _)) = self.buffered.take_if(|(_, pending)| *pending == 0)
                        {
                            pipe.recycle();
                        }
                    }
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                    Err(e) => return Poll::Ready(Err(e)),
                }
            } else if self.eof {
                return Poll::Ready(Ok(()));
            } else {
                ready!(from.poll_read_ready(cx))?;
                let pipe = Pipe::take()?;
                let fd = pipe.write.as_raw_fd();
                match from.try_io(Interest::READABLE, || {
                    splice(from.as_raw_fd(), fd, PIPE_SIZE)
                }) {
                    Ok(0) => {
                        pipe.recycle();
                        self.eof = true;
                        // The peer may already be gone; nothing left to tell it then.
                        let _ = SockRef::from(to).shutdown(Shutdown::Write);
                    }
                    Ok(n) => self.buffered = Some((pipe, n)),
                    Err(e) if e.kind() == io::ErrorKind::WouldBlock => pipe.recycle(),
                    Err(e) => return Poll::Ready(Err(e)),
                }
            }
        }
    }
}

/// Copies both directions until each side has sent EOF. Returns bytes sent `a -> b`
/// and `b -> a`, also added to `counters` as they go.
pub async fn bidirectional(
    a: &TcpStream,
    b: &TcpStream,
    counters: Option<[&AtomicU64; 2]>,
) -> io::Result<(u64, u64)> {
    let [forward_counter, backward_counter] = counters.map_or([None; 2], |c| c.map(Some));
    let mut forward = Half::default();
    let mut backward = Half::default();
    poll_fn(|cx| {
        let forward_done = forward.poll(cx, a, b, forward_counter)?.is_ready();
        let backward_done = backward.poll(cx, b, a, backward_counter)?.is_ready();
        if forward_done && backward_done {
            Poll::Ready(Ok((forward.bytes, backward.bytes)))
        } else {
            Poll::Pending
        }
    })
    .await
}
