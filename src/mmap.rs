//! Memory mapped for the kernel to share: io_uring's queues, and AF_XDP's rings and
//! frames.

use std::io;
use std::os::fd::RawFd;
use std::ptr;

pub struct Map {
    ptr: *mut u8,
    len: usize,
}

// SAFETY: a plain mapping, which belongs to whichever thread holds it.
unsafe impl Send for Map {}
// SAFETY: `&Map` only hands out pointers, which their users synchronize.
unsafe impl Sync for Map {}

impl Map {
    /// `len` bytes of what `fd` maps at `offset`, made present right away.
    pub fn shared(fd: RawFd, len: usize, offset: libc::off_t) -> io::Result<Self> {
        Self::new(fd, len, offset, libc::MAP_SHARED | libc::MAP_POPULATE)
    }

    /// `len` bytes of fresh, zeroed memory, aligned on a page.
    pub fn anonymous(len: usize) -> io::Result<Self> {
        Self::new(-1, len, 0, libc::MAP_PRIVATE | libc::MAP_ANONYMOUS)
    }

    fn new(fd: RawFd, len: usize, offset: libc::off_t, flags: libc::c_int) -> io::Result<Self> {
        // SAFETY: a fresh mapping, which nothing else uses.
        let ptr = unsafe {
            libc::mmap(
                ptr::null_mut(),
                len,
                libc::PROT_READ | libc::PROT_WRITE,
                flags,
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

    pub fn ptr(&self) -> *mut u8 {
        self.ptr
    }

    pub fn len(&self) -> usize {
        self.len
    }

    /// # Safety
    /// `offset` must be within the mapping and aligned for a `T`.
    pub unsafe fn at<T>(&self, offset: u64) -> *mut T {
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
