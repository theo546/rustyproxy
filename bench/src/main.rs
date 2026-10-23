//! Load generator and echo servers for measuring rustyproxy.
//!
//! ```text
//! rustyproxy-bench udp-echo <addr> [--threads N]
//! rustyproxy-bench tcp-echo <addr>
//! rustyproxy-bench udp <target> [--flows N] [--size B] [--pps N] [--secs S] [--threads N]
//! rustyproxy-bench tcp <target> [--flows N] [--size B] [--pps N] [--secs S]
//! rustyproxy-bench local <rustyproxy binary> [--secs S]
//! ```
//!
//! Clients send to an echo server and time the round trip. `--pps` is per flow; 0
//! sends as fast as possible. Results are printed as one `key=value` line.

// Statistics are computed in floating point on purpose.
#![allow(clippy::cast_precision_loss)]

mod batch;
mod local;

use std::io::{self, Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, Shutdown, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::process::ExitCode;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering::Relaxed};
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::{Duration, Instant};

use socket2::{Domain, Socket, Type};

use crate::batch::Batch;

const DRAIN: Duration = Duration::from_secs(1);
const SOCKET_BUFFER: usize = 4 << 20;

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let result = match args.as_slice() {
        [cmd, addr, rest @ ..] => match (cmd.as_str(), Options::parse(rest)) {
            (_, Err(e)) => Err(e),
            ("udp-echo", Ok(o)) => parse_addr(addr).and_then(|a| udp_echo(a, o.threads)),
            ("tcp-echo", Ok(_)) => parse_addr(addr).and_then(tcp_echo),
            ("udp", Ok(o)) => parse_addr(addr)
                .and_then(|a| udp_load(a, &o))
                .map(|r| println!("{r}")),
            ("tcp", Ok(o)) => parse_addr(addr)
                .and_then(|a| tcp_load(a, &o))
                .map(|r| println!("{r}")),
            ("local", Ok(o)) => local::run(addr.as_ref(), &o),
            _ => Err(usage()),
        },
        _ => Err(usage()),
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("rustyproxy-bench: {e}");
            ExitCode::FAILURE
        }
    }
}

fn usage() -> io::Error {
    io::Error::other("usage: rustyproxy-bench <udp-echo|tcp-echo|udp|tcp|local> <addr> [options]")
}

fn parse_addr(addr: &str) -> io::Result<SocketAddr> {
    addr.parse()
        .map_err(|_| io::Error::other(format!("bad address {addr}")))
}

#[derive(Clone, Copy)]
struct Options {
    flows: usize,
    size: usize,
    pps: u64,
    secs: u64,
    threads: usize,
}

impl Options {
    fn parse(args: &[String]) -> io::Result<Self> {
        let mut options = Self {
            flows: 1,
            size: 1200,
            pps: 0,
            secs: 10,
            threads: 4,
        };
        for pair in args.chunks(2) {
            let [key, value] = pair else {
                return Err(usage());
            };
            let value: u64 = value
                .parse()
                .map_err(|_| io::Error::other(format!("bad value {value}")))?;
            match key.as_str() {
                "--flows" => options.flows = value as usize,
                "--size" => options.size = value as usize,
                "--pps" => options.pps = value,
                "--secs" => options.secs = value,
                "--threads" => options.threads = value as usize,
                _ => return Err(usage()),
            }
        }
        options.size = options.size.max(16);
        options.flows = options.flows.max(1);
        options.threads = options.threads.max(1);
        Ok(options)
    }
}

fn udp_socket(addr: SocketAddr, reuse_port: bool) -> io::Result<UdpSocket> {
    let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
    if reuse_port {
        socket.set_reuse_port(true)?;
    }
    socket.set_recv_buffer_size(SOCKET_BUFFER)?;
    socket.set_send_buffer_size(SOCKET_BUFFER)?;
    socket.bind(&addr.into())?;
    Ok(socket.into())
}

fn udp_echo(addr: SocketAddr, threads: usize) -> io::Result<()> {
    let sockets = (0..threads)
        .map(|_| udp_socket(addr, true))
        .collect::<io::Result<Vec<_>>>()?;
    eprintln!("udp echo on {addr}");
    let workers: Vec<_> = sockets
        .into_iter()
        .map(|socket| {
            thread::spawn(move || {
                let mut batch = Batch::new(64, 65536);
                let fd = socket.as_raw_fd();
                loop {
                    if let Ok(n) = batch.recv(fd, true) {
                        batch.send_back(fd, n);
                    }
                }
            })
        })
        .collect();
    for worker in workers {
        let _ = worker.join();
    }
    Ok(())
}

fn tcp_echo(addr: SocketAddr) -> io::Result<()> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, None)?;
    socket.set_reuse_address(true)?;
    socket.bind(&addr.into())?;
    socket.listen(4096)?;
    let listener: TcpListener = socket.into();
    eprintln!("tcp echo on {addr}");
    for stream in listener.incoming() {
        let Ok(mut stream) = stream else { continue };
        thread::spawn(move || {
            let _ = stream.set_nodelay(true);
            let mut buf = vec![0; 1 << 18];
            while let Ok(n @ 1..) = stream.read(&mut buf) {
                if stream.write_all(&buf[..n]).is_err() {
                    break;
                }
            }
        });
    }
    Ok(())
}

/// Round-trip times with 1 µs resolution up to one second.
struct Stats {
    sent: u64,
    received: u64,
    bytes: u64,
    rtt_us: Vec<u32>,
}

impl Stats {
    fn new() -> Self {
        Self {
            sent: 0,
            received: 0,
            bytes: 0,
            rtt_us: vec![0; 1_000_001],
        }
    }

    fn record(&mut self, rtt: Duration) {
        let us = (rtt.as_micros() as usize).min(self.rtt_us.len() - 1);
        self.rtt_us[us] += 1;
    }

    fn merge(&mut self, other: &Self) {
        self.sent += other.sent;
        self.received += other.received;
        self.bytes += other.bytes;
        for (a, b) in self.rtt_us.iter_mut().zip(&other.rtt_us) {
            *a += b;
        }
    }

    fn percentile(&self, p: f64) -> usize {
        let total: u64 = self.rtt_us.iter().map(|&n| u64::from(n)).sum();
        let target = ((total as f64 * p).ceil() as u64).max(1);
        let mut seen = 0;
        for (us, &n) in self.rtt_us.iter().enumerate() {
            seen += u64::from(n);
            if seen >= target {
                return us;
            }
        }
        0
    }

    fn report(&self, secs: u64) -> String {
        let loss = if self.sent == 0 {
            0.0
        } else {
            100.0 * (1.0 - self.received as f64 / self.sent as f64)
        };
        format!(
            "sent={} received={} loss={loss:.3}% gbps={:.3} p50_us={} p99_us={} p999_us={} max_us={}",
            self.sent,
            self.received,
            self.bytes as f64 * 8.0 / secs as f64 / 1e9,
            self.percentile(0.5),
            self.percentile(0.99),
            self.percentile(0.999),
            self.percentile(1.0),
        )
    }
}

fn unspecified(target: SocketAddr) -> SocketAddr {
    if target.is_ipv4() {
        (Ipv4Addr::UNSPECIFIED, 0).into()
    } else {
        (Ipv6Addr::UNSPECIFIED, 0).into()
    }
}

/// Measured datagrams carry a non-zero marker and their send time, since `epoch`.
fn stamp(buf: &mut [u8], sent: Duration) {
    buf[..8].copy_from_slice(&1u64.to_le_bytes());
    buf[8..16].copy_from_slice(&(sent.as_nanos() as u64).to_le_bytes());
}

/// Round trip of a measured datagram; `None` for warm-up ones, which are all zeros.
fn rtt(buf: &[u8], epoch: Instant) -> Option<Duration> {
    let field = |range: std::ops::Range<usize>| u64::from_le_bytes(buf[range].try_into().unwrap());
    (field(0..8) != 0).then(|| {
        epoch
            .elapsed()
            .saturating_sub(Duration::from_nanos(field(8..16)))
    })
}

/// Echoed bytes are what counts: the same payload crossed the proxy twice.
fn udp_load(target: SocketAddr, o: &Options) -> io::Result<String> {
    let epoch = Instant::now();
    let threads = o.threads.min(o.flows);
    let workers: Vec<_> = (0..threads)
        .map(|t| {
            let flows = o.flows / threads + usize::from(t < o.flows % threads);
            let o = *o;
            thread::spawn(move || udp_worker(target, flows, &o, epoch))
        })
        .collect();
    let mut total = Stats::new();
    for worker in workers {
        total.merge(&worker.join().expect("worker panicked")?);
    }
    Ok(format!(
        "udp flows={} size={} pps={} {}",
        o.flows,
        o.size,
        o.pps,
        total.report(o.secs)
    ))
}

fn udp_worker(target: SocketAddr, flows: usize, o: &Options, epoch: Instant) -> io::Result<Stats> {
    let sockets = (0..flows)
        .map(|_| {
            let socket = udp_socket(unspecified(target), false)?;
            socket.connect(target)?;
            socket.set_nonblocking(true)?;
            Ok(socket)
        })
        .collect::<io::Result<Vec<_>>>()?;
    let mut poll = Epoll::new(sockets.iter().map(AsRawFd::as_raw_fd))?;
    let mut out = Batch::new(32, o.size);
    let mut inbound = Batch::new(64, 65536);
    warm_up(&sockets, &mut poll, &mut out, &mut inbound, o.size)?;
    let mut stats = Stats::new();
    let start = Instant::now();
    let end = start + Duration::from_secs(o.secs);
    // Flows send at evenly spread phases, like independent players would.
    let interval = 1_000_000_000 / o.pps.max(1);
    let mut next: Vec<u64> = (0..flows as u64)
        .map(|k| k * interval / flows as u64)
        .collect();
    loop {
        let now = Instant::now();
        if now >= end + DRAIN {
            break;
        }
        if now < end {
            let elapsed = (now - start).as_nanos() as u64;
            for (socket, next) in sockets.iter().zip(&mut next) {
                let count = if o.pps == 0 {
                    32
                } else if elapsed >= *next {
                    ((elapsed - *next) / interval + 1).min(32)
                } else {
                    0
                };
                for i in 0..count as usize {
                    stamp(out.buf(i), epoch.elapsed());
                }
                stats.sent += out.send_all(socket.as_raw_fd(), count as usize, o.size) as u64;
                *next += count * interval;
            }
        }
        // Busy polling keeps the measured round trip free of timer slack.
        for fd in poll.wait(0)? {
            while let Ok(n) = inbound.recv(fd, false) {
                for i in 0..n {
                    if let Some(rtt) = rtt(inbound.data(i), epoch) {
                        stats.received += 1;
                        stats.bytes += inbound.len(i) as u64;
                        stats.record(rtt);
                    }
                }
            }
        }
    }
    Ok(stats)
}

/// Opens every flow through the proxy before measuring, as established players would
/// be. `out` is still all zeros, which marks these datagrams as warm-up.
fn warm_up(
    sockets: &[UdpSocket],
    poll: &mut Epoll,
    out: &mut Batch,
    inbound: &mut Batch,
    size: usize,
) -> io::Result<()> {
    for socket in sockets {
        out.send_all(socket.as_raw_fd(), 1, size);
    }
    let deadline = Instant::now() + Duration::from_secs(2);
    let mut replies = 0;
    while replies < sockets.len() && Instant::now() < deadline {
        for fd in poll.wait(1)? {
            while let Ok(n) = inbound.recv(fd, false) {
                replies += n;
            }
        }
    }
    Ok(())
}

fn tcp_load(target: SocketAddr, o: &Options) -> io::Result<String> {
    let epoch = Instant::now();
    let stop = Arc::new(AtomicBool::new(false));
    let ready = Arc::new(Barrier::new(o.flows + 1));
    let workers: Vec<_> = (0..o.flows)
        .map(|k| {
            let o = *o;
            let (stop, ready) = (stop.clone(), ready.clone());
            thread::spawn(move || {
                if o.pps == 0 {
                    tcp_bulk(target, &o, &stop, &ready)
                } else {
                    tcp_ping(target, &o, epoch, &ready, k)
                }
            })
        })
        .collect();
    ready.wait();
    thread::sleep(Duration::from_secs(o.secs));
    stop.store(true, Relaxed);
    let mut total = Stats::new();
    for worker in workers {
        total.merge(&worker.join().expect("worker panicked")?);
    }
    Ok(format!(
        "tcp conns={} size={} pps={} {}",
        o.flows,
        o.size,
        o.pps,
        total.report(o.secs)
    ))
}

/// Workers wait on `ready` once connected, so that only steady state is measured.
/// Worker `k` sends at its own phase, like independent players would.
fn tcp_ping(
    target: SocketAddr,
    o: &Options,
    epoch: Instant,
    ready: &Barrier,
    k: usize,
) -> io::Result<Stats> {
    let connected = TcpStream::connect(target).and_then(|mut stream| {
        stream.set_nodelay(true)?;
        stream.set_read_timeout(Some(Duration::from_secs(5)))?;
        let mut buf = vec![0; o.size];
        stream.write_all(&buf)?;
        stream.read_exact(&mut buf)?;
        Ok(stream)
    });
    ready.wait();
    let mut stream = connected?;
    let mut stats = Stats::new();
    let mut buf = vec![0; o.size];
    let interval = Duration::from_nanos(1_000_000_000 / o.pps);
    let start = Instant::now();
    let end = start + Duration::from_secs(o.secs);
    let mut next = start + interval * k as u32 / o.flows as u32;
    while next < end {
        thread::sleep(next.saturating_duration_since(Instant::now()));
        stats.sent += 1;
        stamp(&mut buf, epoch.elapsed());
        stream.write_all(&buf)?;
        stream.read_exact(&mut buf)?;
        stats.received += 1;
        stats.bytes += buf.len() as u64;
        stats.record(rtt(&buf, epoch).unwrap_or_default());
        next += interval;
    }
    Ok(stats)
}

fn tcp_bulk(
    target: SocketAddr,
    o: &Options,
    stop: &AtomicBool,
    ready: &Barrier,
) -> io::Result<Stats> {
    let connected = TcpStream::connect(target);
    ready.wait();
    let stream = connected?;
    let mut reader = stream.try_clone()?;
    let received = Arc::new(AtomicU64::new(0));
    let counter = received.clone();
    let reading = thread::spawn(move || {
        let mut buf = vec![0; 1 << 18];
        while let Ok(n @ 1..) = reader.read(&mut buf) {
            counter.fetch_add(n as u64, Relaxed);
        }
    });
    let mut writer = &stream;
    let buf = vec![0x5a; o.size.max(1 << 16)];
    let start = Instant::now();
    while !stop.load(Relaxed) {
        writer.write_all(&buf)?;
    }
    let echoed = received.load(Relaxed) as f64;
    let elapsed = start.elapsed().as_secs_f64();
    stream.shutdown(Shutdown::Write)?;
    let _ = reading.join();
    let mut stats = Stats::new();
    stats.bytes = (echoed * o.secs as f64 / elapsed) as u64;
    Ok(stats)
}

struct Epoll {
    fd: OwnedFd,
    events: Vec<libc::epoll_event>,
}

impl Epoll {
    fn new(fds: impl Iterator<Item = RawFd>) -> io::Result<Self> {
        // SAFETY: plain syscall without pointers.
        let epoll = unsafe { libc::epoll_create1(libc::EPOLL_CLOEXEC) };
        if epoll < 0 {
            return Err(io::Error::last_os_error());
        }
        let poll = Self {
            // SAFETY: `epoll` was just created and is owned by nobody else.
            fd: unsafe { OwnedFd::from_raw_fd(epoll) },
            events: vec![libc::epoll_event { events: 0, u64: 0 }; 256],
        };
        for fd in fds {
            let mut event = libc::epoll_event {
                events: libc::EPOLLIN as u32,
                u64: fd as u64,
            };
            // SAFETY: `event` is a valid epoll_event for the duration of the call.
            if unsafe { libc::epoll_ctl(epoll, libc::EPOLL_CTL_ADD, fd, &raw mut event) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(poll)
    }

    fn wait(&mut self, timeout_ms: i32) -> io::Result<impl Iterator<Item = RawFd> + '_> {
        // SAFETY: `events` has room for the advertised number of entries.
        let n = unsafe {
            libc::epoll_wait(
                self.fd.as_raw_fd(),
                self.events.as_mut_ptr(),
                self.events.len() as i32,
                timeout_ms,
            )
        };
        let n = if let Ok(n) = usize::try_from(n) {
            n
        } else {
            let error = io::Error::last_os_error();
            if error.kind() != io::ErrorKind::Interrupted {
                return Err(error);
            }
            0
        };
        Ok(self.events[..n].iter().map(|e| e.u64 as RawFd))
    }
}
