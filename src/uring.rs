//! A minimal io_uring, for one thing: sending and receiving on many sockets with one
//! system call, where each socket would take its own. Sockets are used without
//! waiting, so that every operation completes within that call: no buffer stays lent
//! to the kernel once it returns.

use std::io;
use std::marker::PhantomData;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering::{Acquire, Relaxed, Release};

use crate::proxy_protocol;

// From linux/io_uring.h, which libc does not cover.
/// Submission goes on past an entry that fails to submit: all of them complete.
const SETUP_SUBMIT_ALL: u32 = 1 << 7;
const ENTER_GETEVENTS: u32 = 1 << 0;
const OFF_SQ_RING: libc::off_t = 0;
const OFF_SQES: libc::off_t = 0x1000_0000;
const OP_SENDMSG: u8 = 9;
const OP_RECVMSG: u8 = 10;

#[repr(C)]
#[derive(Default)]
struct SqOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    flags: u32,
    dropped: u32,
    array: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Default)]
struct CqOffsets {
    head: u32,
    tail: u32,
    ring_mask: u32,
    ring_entries: u32,
    overflow: u32,
    cqes: u32,
    flags: u32,
    resv1: u32,
    user_addr: u64,
}

#[repr(C)]
#[derive(Default)]
struct Params {
    sq_entries: u32,
    cq_entries: u32,
    flags: u32,
    sq_thread_cpu: u32,
    sq_thread_idle: u32,
    features: u32,
    wq_fd: u32,
    resv: [u32; 3],
    sq_off: SqOffsets,
    cq_off: CqOffsets,
}

/// A submission queue entry, as `sendmsg` and `recvmsg` use it.
#[repr(C)]
pub struct Sqe {
    opcode: u8,
    flags: u8,
    ioprio: u16,
    fd: i32,
    off: u64,
    addr: u64,
    len: u32,
    msg_flags: u32,
    user_data: u64,
    buf_index: u16,
    personality: u16,
    file_index: u32,
    addr3: u64,
    pad: u64,
}

impl Sqe {
    fn msg(opcode: u8, fd: RawFd, msg: *const libc::msghdr, user_data: u64) -> Self {
        Self {
            opcode,
            flags: 0,
            ioprio: 0,
            fd,
            off: 0,
            addr: msg.addr() as u64,
            len: 1,
            // Without it, the kernel would wait for room to send or for something to
            // receive, past the call.
            msg_flags: libc::MSG_DONTWAIT as u32,
            user_data,
            buf_index: 0,
            personality: 0,
            file_index: 0,
            addr3: 0,
            pad: 0,
        }
    }

    pub fn recvmsg(fd: RawFd, msg: *mut libc::msghdr, user_data: u64) -> Self {
        Self::msg(OP_RECVMSG, fd, msg, user_data)
    }
}

#[repr(C)]
struct Cqe {
    user_data: u64,
    res: i32,
    flags: u32,
}

/// Memory shared with the kernel.
struct Map {
    ptr: *mut u8,
    len: usize,
}

impl Map {
    fn new(fd: RawFd, len: usize, offset: libc::off_t) -> io::Result<Self> {
        // SAFETY: a fresh shared mapping of the ring's own memory.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_POPULATE,
                fd,
                offset,
            )
        };
        if ptr == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            ptr: ptr.cast(),
            len,
        })
    }

    /// # Safety
    /// `offset` must be within the mapping and aligned for a `T`.
    unsafe fn at<T>(&self, offset: u32) -> *mut T {
        // SAFETY: guaranteed by the caller.
        unsafe { self.ptr.add(offset as usize).cast() }
    }
}

impl Drop for Map {
    fn drop(&mut self) {
        // SAFETY: unmaps exactly what `new` mapped, which nothing uses any more.
        unsafe { libc::munmap(self.ptr.cast(), self.len) };
    }
}

/// What a queued send points to, until it completes.
struct Send {
    msg: libc::msghdr,
    iov: [libc::iovec; 2],
    prefix: [u8; proxy_protocol::V2_MAX_LEN],
}

pub struct Ring {
    fd: OwnedFd,
    /// Both queues, which the pointers below lead into.
    _rings: Map,
    sqes: Map,
    sq_tail: *const AtomicU32,
    sq_mask: u32,
    cq_head: *const AtomicU32,
    cq_tail: *const AtomicU32,
    cq_mask: u32,
    cqes: *const Cqe,
    /// The submission queue's tail, which the kernel sees on each call.
    tail: u32,
    /// Entries queued since the last call, at most `entries`.
    queued: u32,
    entries: u32,
    sends: Box<[Send]>,
}

// SAFETY: the pointers lead into the ring's own mappings, which go along with it to
// whichever thread uses it; `&mut self` keeps that to one at a time.
unsafe impl std::marker::Send for Ring {}

impl Ring {
    /// Needs Linux 5.18 or later, for `IORING_SETUP_SUBMIT_ALL`.
    #[cfg(not(miri))]
    pub fn new(entries: u32) -> io::Result<Self> {
        let mut params = Params {
            flags: SETUP_SUBMIT_ALL,
            ..Params::default()
        };
        // SAFETY: `params` is valid for the duration of the call.
        let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, entries, &raw mut params) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: the kernel just created this descriptor for us.
        let fd = unsafe { OwnedFd::from_raw_fd(fd as RawFd) };
        let (sq, cq) = (&params.sq_off, &params.cq_off);
        // Both queues share a mapping since Linux 5.4.
        let rings = Map::new(
            fd.as_raw_fd(),
            (sq.array as usize + params.sq_entries as usize * size_of::<u32>())
                .max(cq.cqes as usize + params.cq_entries as usize * size_of::<Cqe>()),
            OFF_SQ_RING,
        )?;
        let sqes = Map::new(
            fd.as_raw_fd(),
            params.sq_entries as usize * size_of::<Sqe>(),
            OFF_SQES,
        )?;
        // SAFETY: the kernel gave these offsets into the mapping, aligned for their type.
        let (sq_mask, cq_mask, array) = unsafe {
            (
                *rings.at::<u32>(sq.ring_mask),
                *rings.at::<u32>(cq.ring_mask),
                rings.at::<u32>(sq.array),
            )
        };
        // Entries are always taken in order: slot `i` of the queue is entry `i`.
        for i in 0..params.sq_entries {
            // SAFETY: the array has `sq_entries` slots.
            unsafe { array.add(i as usize).write(i) };
        }
        // SAFETY: plain C structs, for which all-zero is valid.
        let send = || unsafe { std::mem::zeroed::<Send>() };
        Ok(Self {
            // SAFETY: as above.
            sq_tail: unsafe { rings.at(sq.tail) },
            sq_mask,
            // SAFETY: as above.
            cq_head: unsafe { rings.at(cq.head) },
            // SAFETY: as above.
            cq_tail: unsafe { rings.at(cq.tail) },
            cq_mask,
            // SAFETY: as above.
            cqes: unsafe { rings.at(cq.cqes) },
            tail: 0,
            queued: 0,
            entries: params.sq_entries,
            sends: (0..params.sq_entries).map(|_| send()).collect(),
            fd,
            _rings: rings,
            sqes,
        })
    }

    /// Miri cannot make the system calls.
    #[cfg(miri)]
    pub fn new(_entries: u32) -> io::Result<Self> {
        Err(io::ErrorKind::Unsupported.into())
    }

    pub fn is_full(&self) -> bool {
        self.queued == self.entries
    }

    /// Queues an entry, which [`Self::complete`] submits.
    ///
    /// # Safety
    /// What the entry points to must stay valid until then. The ring must not be full.
    pub unsafe fn push(&mut self, sqe: Sqe) {
        debug_assert!(!self.is_full());
        let slot = (self.tail & self.sq_mask) as usize;
        // SAFETY: the mapping holds `entries` entries, of which the kernel uses none
        // between calls, as all of them complete within each.
        unsafe { self.sqes.at::<Sqe>(0).add(slot).write(sqe) };
        self.tail = self.tail.wrapping_add(1);
        self.queued += 1;
    }

    /// Submits the entries queued and waits until all completed, passing the user data
    /// and result of each to `done`.
    pub fn complete(&mut self, mut done: impl FnMut(u64, i32)) {
        let (mut submit, mut waiting) = (self.queued, self.queued);
        self.queued = 0;
        if waiting == 0 {
            return;
        }
        // SAFETY: the tail lies in our mapping; the entries before it are written.
        unsafe { (*self.sq_tail).store(self.tail, Release) };
        while waiting > 0 {
            // SAFETY: plain system call on our ring, without a signal mask.
            let n = unsafe {
                libc::syscall(
                    libc::SYS_io_uring_enter,
                    self.fd.as_raw_fd(),
                    submit,
                    waiting,
                    ENTER_GETEVENTS,
                    ptr::null::<libc::sigset_t>(),
                    0,
                )
            };
            if let Ok(n) = u32::try_from(n) {
                submit -= n;
            } else {
                let error = io::Error::last_os_error();
                // Interrupted, or out of resources until completions are taken.
                let Some(libc::EINTR | libc::EAGAIN | libc::EBUSY) = error.raw_os_error() else {
                    // Entries might still point into buffers about to be reused.
                    panic!("io_uring: {error}");
                };
            }
            // SAFETY: both indices lie in our mapping; completions up to the tail are
            // written, and the head is ours to move.
            unsafe {
                let mut head = (*self.cq_head).load(Relaxed);
                let tail = (*self.cq_tail).load(Acquire);
                while head != tail {
                    let cqe = &*self.cqes.add((head & self.cq_mask) as usize);
                    done(cqe.user_data, cqe.res);
                    head = head.wrapping_add(1);
                    waiting -= 1;
                }
                (*self.cq_head).store(head, Release);
            }
        }
    }

    /// Datagrams to send, each on its own connected socket, pointing into buffers
    /// borrowed for `'a`: all complete before the batch is gone.
    pub fn sends(&mut self) -> Sends<'_> {
        // Left by a batch that was leaked rather than dropped: their buffers may be
        // gone, and the kernel never saw them.
        self.tail = self.tail.wrapping_sub(self.queued);
        self.queued = 0;
        Sends {
            ring: self,
            failed: Vec::new(),
            payloads: PhantomData,
        }
    }
}

pub struct Sends<'a> {
    ring: &'a mut Ring,
    /// Tokens and errors of the sends that failed so far.
    failed: Vec<(u64, i32)>,
    payloads: PhantomData<&'a [u8]>,
}

impl<'a> Sends<'a> {
    /// Queues `payload`, preceded by `prefix`, for the connected socket `fd`. A failure
    /// comes back with `token`.
    pub fn push(&mut self, fd: RawFd, prefix: &[u8], payload: &'a [u8], token: u64) {
        let ring = &mut *self.ring;
        if ring.is_full() {
            ring.complete(collect(&mut self.failed));
        }
        let send = &mut ring.sends[ring.queued as usize];
        send.prefix[..prefix.len()].copy_from_slice(prefix);
        send.iov = [
            libc::iovec {
                iov_base: send.prefix.as_mut_ptr().cast(),
                iov_len: prefix.len(),
            },
            libc::iovec {
                iov_base: payload.as_ptr().cast_mut().cast(),
                iov_len: payload.len(),
            },
        ];
        send.msg.msg_iov = send.iov.as_mut_ptr();
        send.msg.msg_iovlen = 2;
        let sqe = Sqe::msg(OP_SENDMSG, fd, &raw const send.msg, token);
        // SAFETY: the entry points into `sends`, which the ring keeps, and at `payload`,
        // borrowed for as long as this batch, which completes everything when it goes.
        unsafe { ring.push(sqe) };
    }

    /// Sends everything queued, then reports each failure with its token. A full
    /// socket buffer is no failure: its datagram is dropped, as it would be later on.
    pub fn finish(mut self, mut failed: impl FnMut(u64, io::Error)) {
        self.ring.complete(collect(&mut self.failed));
        for &(token, error) in &self.failed {
            failed(token, io::Error::from_raw_os_error(-error));
        }
    }
}

impl Drop for Sends<'_> {
    fn drop(&mut self) {
        self.ring.complete(collect(&mut self.failed));
    }
}

fn collect(failed: &mut Vec<(u64, i32)>) -> impl FnMut(u64, i32) + '_ {
    |token, res| {
        if res < 0 && res != -libc::EAGAIN {
            failed.push((token, res));
        }
    }
}

#[cfg(test)]
mod tests {
    use std::net::UdpSocket;

    use super::*;

    /// Datagrams to several sockets leave with one call, more than the ring holds
    /// with a few; a socket whose peer is gone tells with its token.
    #[test]
    #[cfg_attr(miri, ignore = "real sockets")]
    fn sends_on_many_sockets() {
        let Ok(mut ring) = Ring::new(4) else {
            return eprintln!("no io_uring here");
        };
        let receivers = [(); 6].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
        let connected = |to: &UdpSocket| {
            let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
            socket.connect(to.local_addr().unwrap()).unwrap();
            socket
        };
        let senders = receivers.each_ref().map(connected);
        // Nobody listens there: the first datagram brings back an ICMP error, which
        // the second send reports.
        let gone = connected(&UdpSocket::bind("127.0.0.1:0").unwrap());
        let payloads: Vec<_> = (0..6u8).map(|i| vec![i; 100 * usize::from(i)]).collect();
        for _ in 0..2 {
            let mut sends = ring.sends();
            for (i, (sender, payload)) in senders.iter().zip(&payloads).enumerate() {
                sends.push(sender.as_raw_fd(), b"pre", payload, i as u64);
            }
            sends.push(gone.as_raw_fd(), b"", b"x", 42);
            let mut failed = Vec::new();
            sends.finish(|token, e| failed.push((token, e.kind())));
            for (receiver, payload) in receivers.iter().zip(&payloads) {
                let mut buf = [0; 1024];
                let n = receiver.recv(&mut buf).unwrap();
                assert_eq!(&buf[..n], [&b"pre"[..], payload].concat());
            }
            if !failed.is_empty() {
                assert_eq!(failed, [(42, io::ErrorKind::ConnectionRefused)]);
                return;
            }
        }
        panic!("no error for a socket without peer");
    }
}
