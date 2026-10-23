use std::io;
use std::mem::zeroed;
use std::os::fd::RawFd;
use std::ptr;

/// Fixed-size message slots for `recvmmsg`/`sendmmsg`.
pub struct Batch {
    size: usize,
    bufs: Vec<u8>,
    iovs: Vec<libc::iovec>,
    msgs: Vec<libc::mmsghdr>,
    names: Vec<libc::sockaddr_storage>,
}

impl Batch {
    pub fn new(count: usize, size: usize) -> Self {
        Self {
            size,
            bufs: vec![0; count * size],
            // SAFETY: plain C structs for which all-zero is valid.
            iovs: (0..count).map(|_| unsafe { zeroed() }).collect(),
            // SAFETY: as above.
            msgs: (0..count).map(|_| unsafe { zeroed() }).collect(),
            // SAFETY: as above.
            names: (0..count).map(|_| unsafe { zeroed() }).collect(),
        }
    }

    pub fn buf(&mut self, i: usize) -> &mut [u8] {
        &mut self.bufs[i * self.size..(i + 1) * self.size]
    }

    pub fn len(&self, i: usize) -> usize {
        self.msgs[i].msg_len as usize
    }

    pub fn data(&self, i: usize) -> &[u8] {
        &self.bufs[i * self.size..i * self.size + self.len(i)]
    }

    /// Points the first `count` messages at their buffers, right before a call:
    /// writing a buffer through a reference would invalidate older pointers.
    fn prepare(&mut self, count: usize, len: usize, names: bool) {
        let (bufs, iovs, addrs) = (
            self.bufs.as_mut_ptr(),
            self.iovs.as_mut_ptr(),
            self.names.as_mut_ptr(),
        );
        for (i, msg) in self.msgs[..count].iter_mut().enumerate() {
            let hdr = &mut msg.msg_hdr;
            // SAFETY: `i` is within every buffer.
            unsafe {
                iovs.add(i).write(libc::iovec {
                    iov_base: bufs.add(i * self.size).cast(),
                    iov_len: len,
                });
                hdr.msg_iov = iovs.add(i);
                (hdr.msg_name, hdr.msg_namelen) = if names {
                    (
                        addrs.add(i).cast(),
                        size_of::<libc::sockaddr_storage>() as _,
                    )
                } else {
                    (ptr::null_mut(), 0)
                };
            }
            hdr.msg_iovlen = 1;
        }
    }

    /// Returns as soon as one datagram is available, even on blocking sockets.
    pub fn recv(&mut self, fd: RawFd, names: bool) -> io::Result<usize> {
        let count = self.msgs.len();
        self.prepare(count, self.size, names);
        // SAFETY: every message points at live buffers of the advertised sizes.
        let n = unsafe {
            libc::recvmmsg(
                fd,
                self.msgs.as_mut_ptr(),
                count as _,
                libc::MSG_WAITFORONE as _,
                ptr::null_mut(),
            )
        };
        usize::try_from(n).map_err(|_| io::Error::last_os_error())
    }

    /// Echoes the `n` messages just received with sender names back to their senders:
    /// buffers and names are already in place.
    pub fn send_back(&mut self, fd: RawFd, n: usize) {
        let iovs = self.iovs.as_mut_ptr();
        for i in 0..n {
            // SAFETY: `i` is within the buffer; written through the pointers the
            // messages hold, which keeps them valid.
            unsafe { (*iovs.add(i)).iov_len = self.len(i) };
        }
        self.send(fd, n);
    }

    /// Sends `count` messages of `len` bytes on a connected socket; returns how many
    /// the socket accepted.
    pub fn send_all(&mut self, fd: RawFd, count: usize, len: usize) -> usize {
        self.prepare(count, len, false);
        self.send(fd, count)
    }

    fn send(&mut self, fd: RawFd, count: usize) -> usize {
        let (mut done, mut accepted) = (0, 0);
        while done < count {
            // SAFETY: messages `done..count` were prepared above.
            let n = unsafe {
                libc::sendmmsg(fd, self.msgs[done..].as_mut_ptr(), (count - done) as _, 0)
            };
            match usize::try_from(n) {
                Ok(n) => {
                    done += n;
                    accepted += n;
                }
                Err(_) if io::Error::last_os_error().kind() == io::ErrorKind::WouldBlock => break,
                Err(_) => done += 1,
            }
        }
        accepted
    }
}
