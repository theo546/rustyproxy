//! The XDP program that hands the listeners' datagrams over to AF_XDP sockets, and
//! the `bpf(2)` calls it takes: a few dozen instructions, written out here rather
//! than built with a compiler toolchain and a loader library.

use std::io;
use std::net::SocketAddr;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::ptr;

use crate::proto;

// From linux/bpf.h, which libc does not cover.
const MAP_CREATE: u32 = 0;
const MAP_UPDATE_ELEM: u32 = 2;
const MAP_DELETE_ELEM: u32 = 3;
const PROG_LOAD: u32 = 5;
const LINK_CREATE: u32 = 28;
const MAP_TYPE_HASH: u32 = 1;
const MAP_TYPE_XSKMAP: u32 = 17;
const PROG_TYPE_XDP: u32 = 6;
const ATTACH_XDP: u32 = 37;
const XDP_PASS: i32 = 2;
const HELPER_MAP_LOOKUP_ELEM: i32 = 1;
const HELPER_REDIRECT_MAP: i32 = 51;
/// Attach modes: in the driver, before the kernel allocates anything for a packet,
/// or after, which works with any.
pub const NATIVE: u32 = 1 << 2;
pub const GENERIC: u32 = 1 << 1;

/// Destination address and port, IPv4 mapped to IPv6, as the program reads them.
pub type Key = [u8; 20];

pub fn key(addr: SocketAddr) -> Key {
    let mut key = [0; 20];
    key[..16].copy_from_slice(&proto::to_v6(addr.ip()).octets());
    key[16..18].copy_from_slice(&addr.port().to_be_bytes());
    key
}

fn bpf<T>(cmd: u32, attr: &mut T) -> io::Result<libc::c_long> {
    // SAFETY: `attr` is the attribute struct of `cmd`, valid for the call.
    let ret = unsafe { libc::syscall(libc::SYS_bpf, cmd, ptr::from_mut(attr), size_of::<T>()) };
    if ret < 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(ret)
}

/// For the commands that create something, which they return a descriptor of.
fn create<T>(cmd: u32, attr: &mut T) -> io::Result<OwnedFd> {
    // SAFETY: a descriptor the kernel just made for us.
    bpf(cmd, attr).map(|fd| unsafe { OwnedFd::from_raw_fd(fd as RawFd) })
}

#[repr(C)]
struct MapCreate {
    map_type: u32,
    key_size: u32,
    value_size: u32,
    max_entries: u32,
}

#[repr(C)]
struct MapElem {
    map_fd: u32,
    pad: u32,
    key: u64,
    value: u64,
    flags: u64,
}

pub struct Map(OwnedFd);

impl Map {
    /// The addresses whose datagrams go to AF_XDP sockets.
    pub fn addresses(max: u32) -> io::Result<Self> {
        Self::new(MAP_TYPE_HASH, size_of::<Key>(), 1, max)
    }

    /// AF_XDP sockets by queue.
    pub fn sockets(queues: u32) -> io::Result<Self> {
        Self::new(MAP_TYPE_XSKMAP, 4, 4, queues)
    }

    fn new(map_type: u32, key_size: usize, value_size: u32, max_entries: u32) -> io::Result<Self> {
        let mut attr = MapCreate {
            map_type,
            key_size: key_size as u32,
            value_size,
            max_entries,
        };
        create(MAP_CREATE, &mut attr).map(Self)
    }

    pub fn insert<K, V>(&self, key: &K, value: &V) -> io::Result<()> {
        self.elem(
            MAP_UPDATE_ELEM,
            key,
            ptr::from_ref(value).expose_provenance(),
        )
    }

    /// The kernel wants nothing but zeros past the key.
    pub fn remove<K>(&self, key: &K) -> io::Result<()> {
        self.elem(MAP_DELETE_ELEM, key, 0)
    }

    fn elem<K>(&self, cmd: u32, key: &K, value: usize) -> io::Result<()> {
        let mut attr = MapElem {
            map_fd: self.0.as_raw_fd() as u32,
            pad: 0,
            key: ptr::from_ref(key).expose_provenance() as u64,
            value: value as u64,
            flags: 0,
        };
        bpf(cmd, &mut attr).map(drop)
    }
}

#[repr(C)]
struct ProgLoad {
    prog_type: u32,
    insn_cnt: u32,
    insns: u64,
    license: u64,
    log_level: u32,
    log_size: u32,
    log_buf: u64,
    kern_version: u32,
    prog_flags: u32,
    prog_name: [u8; 16],
    prog_ifindex: u32,
    expected_attach_type: u32,
}

#[repr(C)]
struct LinkCreate {
    prog_fd: u32,
    target_ifindex: u32,
    attach_type: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Insn {
    code: u8,
    /// Destination register in the low half, source in the high one.
    regs: u8,
    off: i16,
    imm: i32,
}

/// The loaded program, which runs on an interface until the link is closed.
pub struct Program(OwnedFd);

impl Program {
    /// Redirects to `sockets`, by receive queue, the UDP datagrams addressed to one of
    /// `addresses`, when the kernel would have taken them whole: in frames of at
    /// most `max` bytes, without IPv4 options, unfragmented. The kernel takes the
    /// rest, and those of queues without a socket.
    pub fn load(addresses: &Map, sockets: &Map, max: i32) -> io::Result<Self> {
        let insns = program(addresses.0.as_raw_fd(), sockets.0.as_raw_fd(), max);
        let license = c"AGPL-3.0-only";
        let mut attr = ProgLoad {
            prog_type: PROG_TYPE_XDP,
            insn_cnt: insns.len() as u32,
            insns: insns.as_ptr().expose_provenance() as u64,
            license: license.as_ptr().expose_provenance() as u64,
            log_level: 0,
            log_size: 0,
            log_buf: 0,
            kern_version: 0,
            prog_flags: 0,
            prog_name: *b"rustyproxy\0\0\0\0\0\0",
            prog_ifindex: 0,
            expected_attach_type: ATTACH_XDP,
        };
        create(PROG_LOAD, &mut attr).map(Self).map_err(|e| {
            // Loaded again for the verifier to say why.
            let mut log = vec![0u8; 1 << 16];
            (attr.log_level, attr.log_size) = (1, log.len() as u32);
            attr.log_buf = log.as_mut_ptr().expose_provenance() as u64;
            drop(create(PROG_LOAD, &mut attr));
            let text = String::from_utf8_lossy(&log);
            let last = text.trim_end_matches('\0').lines().last().unwrap_or("");
            io::Error::new(e.kind(), format!("{e}: {last}"))
        })
    }

    /// Runs the program on interface `ifindex`, in `mode`, until the link goes.
    pub fn attach(&self, ifindex: u32, mode: u32) -> io::Result<OwnedFd> {
        let mut attr = LinkCreate {
            prog_fd: self.0.as_raw_fd() as u32,
            target_ifindex: ifindex,
            attach_type: ATTACH_XDP,
            flags: mode,
        };
        create(LINK_CREATE, &mut attr)
    }
}

/// Registers, `r10` being the frame pointer.
const R0: u8 = 0;
const R1: u8 = 1;
const R2: u8 = 2;
const R3: u8 = 3;
const R4: u8 = 4;
const R5: u8 = 5;
const R6: u8 = 6;
const R10: u8 = 10;

#[derive(Clone, Copy, PartialEq)]
enum Label {
    Ipv4,
    Lookup,
    Pass,
}

/// An instruction, a jump to a label, or the place of a label.
enum Line {
    Insn(Insn),
    Jump(Insn, Label),
    Here(Label),
}

fn insn(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> Line {
    Line::Insn(Insn {
        code,
        regs: dst | src << 4,
        off,
        imm,
    })
}

fn jump(code: u8, dst: u8, src: u8, imm: i32, to: Label) -> Line {
    let Line::Insn(insn) = insn(code, dst, src, 0, imm) else {
        unreachable!()
    };
    Line::Jump(insn, to)
}

// Opcodes, from linux/bpf_common.h and linux/bpf.h.
const MOV: u8 = 0xbf;
const MOV_IMM: u8 = 0xb7;
const ADD_IMM: u8 = 0x07;
const AND_IMM: u8 = 0x57;
const LOAD_U8: u8 = 0x71;
const LOAD_U16: u8 = 0x69;
const LOAD_U32: u8 = 0x61;
const LOAD_U64: u8 = 0x79;
const STORE_U32: u8 = 0x63;
const STORE_U64: u8 = 0x7b;
const STORE_IMM_U32: u8 = 0x62;
const STORE_IMM_U64: u8 = 0x7a;
const JA: u8 = 0x05;
const JEQ_IMM: u8 = 0x15;
const JNE_IMM: u8 = 0x55;
const JGT: u8 = 0x2d;
const JLT: u8 = 0xad;
const CALL: u8 = 0x85;
const EXIT: u8 = 0x95;
const LOAD_IMM64: u8 = 0x18;
/// Source register of a 64-bit load whose immediate is a map's descriptor.
const PSEUDO_MAP_FD: u8 = 1;

/// Packets are read as little-endian integers: ethertypes and masks below are the
/// network byte order values swapped.
fn program(addresses: RawFd, sockets: RawFd, max: i32) -> Vec<Insn> {
    use Label::{Ipv4, Lookup, Pass};
    let map = |dst, fd| {
        [
            insn(LOAD_IMM64, dst, PSEUDO_MAP_FD, 0, fd),
            insn(0, 0, 0, 0, 0),
        ]
    };
    let mut lines = vec![
        // r6 = context, r2 = packet, r3 = its end.
        insn(MOV, R6, R1, 0, 0),
        insn(LOAD_U32, R2, R6, 0, 0),
        insn(LOAD_U32, R3, R6, 4, 0),
        // Longer than an AF_XDP frame: the kernel's.
        insn(MOV, R4, R2, 0, 0),
        insn(ADD_IMM, R4, 0, 0, max),
        jump(JLT, R4, R3, 0, Pass),
        // Ethernet.
        insn(MOV, R4, R2, 0, 0),
        insn(ADD_IMM, R4, 0, 0, 14),
        jump(JGT, R4, R3, 0, Pass),
        insn(LOAD_U16, R5, R2, 12, 0),
        jump(JEQ_IMM, R5, 0, 0x0008, Ipv4),
        jump(JNE_IMM, R5, 0, 0xdd86, Pass),
        // IPv6, followed by UDP: the key is the destination address and port.
        insn(MOV, R4, R2, 0, 0),
        insn(ADD_IMM, R4, 0, 0, 14 + 40 + 8),
        jump(JGT, R4, R3, 0, Pass),
        insn(LOAD_U8, R5, R2, 14 + 6, 0),
        jump(JNE_IMM, R5, 0, 17, Pass),
        insn(LOAD_U64, R5, R2, 14 + 24, 0),
        insn(STORE_U64, R10, R5, -24, 0),
        insn(LOAD_U64, R5, R2, 14 + 32, 0),
        insn(STORE_U64, R10, R5, -16, 0),
        insn(LOAD_U16, R5, R2, 14 + 40 + 2, 0),
        insn(STORE_U32, R10, R5, -8, 0),
        jump(JA, 0, 0, 0, Lookup),
        // IPv4 without options, of UDP, neither a fragment nor followed by one.
        Line::Here(Ipv4),
        insn(MOV, R4, R2, 0, 0),
        insn(ADD_IMM, R4, 0, 0, 14 + 20 + 8),
        jump(JGT, R4, R3, 0, Pass),
        insn(LOAD_U8, R5, R2, 14, 0),
        jump(JNE_IMM, R5, 0, 0x45, Pass),
        insn(LOAD_U8, R5, R2, 14 + 9, 0),
        jump(JNE_IMM, R5, 0, 17, Pass),
        insn(LOAD_U16, R5, R2, 14 + 6, 0),
        insn(AND_IMM, R5, 0, 0, 0xff3f),
        jump(JNE_IMM, R5, 0, 0, Pass),
        // The address mapped to IPv6: ::ffff:a.b.c.d.
        insn(STORE_IMM_U64, R10, 0, -24, 0),
        insn(STORE_IMM_U32, R10, 0, -16, 0xffff_0000_u32 as i32),
        insn(LOAD_U32, R5, R2, 14 + 16, 0),
        insn(STORE_U32, R10, R5, -12, 0),
        insn(LOAD_U16, R5, R2, 14 + 20 + 2, 0),
        insn(STORE_U32, R10, R5, -8, 0),
        // One of ours: to the socket of this queue, if any.
        Line::Here(Lookup),
    ];
    lines.extend(map(R1, addresses));
    lines.extend([
        insn(MOV, R2, R10, 0, 0),
        insn(ADD_IMM, R2, 0, 0, -24),
        insn(CALL, 0, 0, 0, HELPER_MAP_LOOKUP_ELEM),
        jump(JEQ_IMM, R0, 0, 0, Pass),
    ]);
    lines.extend(map(R1, sockets));
    lines.extend([
        insn(LOAD_U32, R2, R6, 16, 0),
        insn(MOV_IMM, R3, 0, 0, XDP_PASS),
        insn(CALL, 0, 0, 0, HELPER_REDIRECT_MAP),
        insn(EXIT, 0, 0, 0, 0),
        Line::Here(Pass),
        insn(MOV_IMM, R0, 0, 0, XDP_PASS),
        insn(EXIT, 0, 0, 0, 0),
    ]);
    assemble(&lines)
}

/// Resolves jumps, which count instructions from the one after.
fn assemble(lines: &[Line]) -> Vec<Insn> {
    let mut at = Vec::new();
    let mut count = 0;
    for line in lines {
        match line {
            Line::Here(label) => at.push((*label, count)),
            _ => count += 1,
        }
    }
    let mut insns = Vec::with_capacity(count);
    for line in lines {
        match line {
            Line::Insn(insn) => insns.push(*insn),
            Line::Jump(insn, to) => {
                let (_, target) = at.iter().find(|(label, _)| label == to).expect("a label");
                let off = *target as i16 - insns.len() as i16 - 1;
                insns.push(Insn { off, ..*insn });
            }
            Line::Here(_) => {}
        }
    }
    insns
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Needs `CAP_BPF` and `CAP_NET_ADMIN`: without, it says so and passes.
    #[test]
    #[cfg_attr(miri, ignore = "system calls")]
    fn the_verifier_accepts_the_program() {
        let maps = Map::addresses(16).and_then(|addresses| Ok((addresses, Map::sockets(4)?)));
        let (addresses, sockets) = match maps {
            Err(e) if e.kind() == io::ErrorKind::PermissionDenied => {
                return eprintln!("not allowed to load programs here");
            }
            maps => maps.unwrap(),
        };
        addresses
            .insert(&key("192.0.2.1:27015".parse().unwrap()), &1u8)
            .unwrap();
        addresses
            .remove(&key("192.0.2.1:27015".parse().unwrap()))
            .unwrap();
        if let Err(e) = Program::load(&addresses, &sockets, 1792) {
            panic!("{e}");
        }
    }
}
