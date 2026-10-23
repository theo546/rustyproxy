use std::io;
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::os::fd::{AsRawFd, RawFd};
use std::time::Duration;

use libc::c_int;
use socket2::{Domain, Socket, TcpKeepalive, Type};
use tokio::io::Interest;
use tokio::net::{TcpListener, TcpSocket, TcpStream};

/// How long a peer may take to send what a connection starts with.
pub const PREFACE_TIMEOUT: Duration = Duration::from_secs(10);
const TUNNEL_BUFFER: usize = 8 << 20;
const FLOW_BUFFER: usize = 1 << 20;
const BACKLOG: c_int = 4096;

fn set_opt(fd: RawFd, level: c_int, name: c_int, value: c_int) -> io::Result<()> {
    // SAFETY: `value` outlives the call and the length matches its type.
    let ret = unsafe {
        libc::setsockopt(
            fd,
            level,
            name,
            (&raw const value).cast(),
            size_of::<c_int>() as _,
        )
    };
    if ret == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn with_addr(error: &io::Error, what: &str, addr: SocketAddr) -> io::Error {
    io::Error::new(error.kind(), format!("{what} {addr}: {error}"))
}

fn socket(addr: SocketAddr, ty: Type) -> io::Result<Socket> {
    Socket::new(Domain::for_address(addr), ty.nonblocking(), None)
}

/// Accepted connections inherit keepalive from the listener, so that clients gone
/// without a word do not hold their sockets, and the upstream's, forever.
pub fn tcp_listener(addr: SocketAddr, fastopen: bool) -> io::Result<TcpListener> {
    let bind = || {
        let socket = socket(addr, Type::STREAM)?;
        socket.set_reuse_address(true)?;
        socket.set_tcp_nodelay(true)?;
        socket.set_tcp_keepalive(
            &TcpKeepalive::new()
                .with_time(Duration::from_secs(60))
                .with_interval(Duration::from_secs(10))
                .with_retries(3),
        )?;
        if fastopen {
            set_opt(
                socket.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_FASTOPEN,
                BACKLOG,
            )?;
        }
        socket.bind(&addr.into())?;
        socket.listen(BACKLOG)?;
        TcpListener::from_std(socket.into())
    };
    bind().map_err(|e| with_addr(&e, "listen on tcp", addr))
}

pub async fn accept(listener: &TcpListener) -> (TcpStream, SocketAddr) {
    loop {
        match listener.accept().await {
            Ok(accepted) => return accepted,
            Err(e) => {
                // Usually EMFILE; retrying immediately would spin.
                warn!("accept: {e}");
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// `SO_*BUFFORCE` bypasses `net.core.[rw]mem_max` when running with `CAP_NET_ADMIN`.
fn grow_buffers(socket: &Socket, size: usize) -> io::Result<()> {
    let fd = socket.as_raw_fd();
    if set_opt(fd, libc::SOL_SOCKET, libc::SO_RCVBUFFORCE, size as c_int).is_err() {
        socket.set_recv_buffer_size(size)?;
    }
    if set_opt(fd, libc::SOL_SOCKET, libc::SO_SNDBUFFORCE, size as c_int).is_err() {
        socket.set_send_buffer_size(size)?;
    }
    Ok(())
}

pub fn udp_bind(addr: SocketAddr, pktinfo: bool) -> io::Result<UdpSocket> {
    let bind = || {
        let socket = Socket::new(Domain::for_address(addr), Type::DGRAM, None)?;
        grow_buffers(&socket, TUNNEL_BUFFER)?;
        if pktinfo {
            // On dual-stack sockets IPV6_PKTINFO also reports IPv4 destinations, mapped.
            let (level, name) = if addr.is_ipv4() {
                (libc::IPPROTO_IP, libc::IP_PKTINFO)
            } else {
                (libc::IPPROTO_IPV6, libc::IPV6_RECVPKTINFO)
            };
            set_opt(socket.as_raw_fd(), level, name, 1)?;
        }
        socket.bind(&addr.into())?;
        Ok(socket.into())
    };
    bind().map_err(|e| with_addr(&e, "bind udp", addr))
}

/// The edge's socket to its agents: dual-stack unless the host has no IPv6.
pub fn udp_tunnel() -> io::Result<UdpSocket> {
    let socket = if let Ok(socket) = Socket::new(Domain::IPV6, Type::DGRAM, None) {
        socket.set_only_v6(false)?;
        socket.bind(&SocketAddr::from((Ipv6Addr::UNSPECIFIED, 0)).into())?;
        socket
    } else {
        let socket = Socket::new(Domain::IPV4, Type::DGRAM, None)?;
        socket.bind(&SocketAddr::from((Ipv4Addr::UNSPECIFIED, 0)).into())?;
        socket
    };
    grow_buffers(&socket, TUNNEL_BUFFER)?;
    Ok(socket.into())
}

#[derive(Clone, Copy)]
pub struct Spoof {
    pub client: SocketAddr,
    pub mark: Option<u32>,
}

/// Socket to `upstream`, bound to the client's address when spoofing, see
/// `IP_TRANSPARENT` in ip(7).
fn upstream_socket(ty: Type, upstream: SocketAddr, spoof: Option<Spoof>) -> io::Result<Socket> {
    let Some(Spoof { client, mark }) = spoof else {
        return socket(upstream, ty);
    };
    let socket = socket(client, ty)?;
    if client.is_ipv4() {
        socket.set_ip_transparent_v4(true)?;
    } else {
        socket.set_ip_transparent_v6(true)?;
    }
    if let Some(mark) = mark {
        socket.set_mark(mark)?;
    }
    socket.set_reuse_address(true)?;
    // The client port can already be taken locally (client on the same host, or the
    // same client reaching two services), or be below 1024, which takes
    // CAP_NET_BIND_SERVICE; the address is what upstreams care about.
    match socket.bind(&client.into()) {
        Err(e) if matches!(e.raw_os_error(), Some(libc::EADDRINUSE | libc::EACCES)) => {
            socket.bind(&SocketAddr::new(client.ip(), 0).into())?;
        }
        result => result?,
    }
    Ok(socket)
}

pub async fn tcp_upstream(addr: SocketAddr, spoof: Option<Spoof>) -> io::Result<TcpStream> {
    let socket = upstream_socket(Type::STREAM, addr, spoof)?;
    socket.set_tcp_nodelay(true)?;
    TcpSocket::from_std_stream(socket.into())
        .connect(addr)
        .await
}

pub fn udp_upstream(addr: SocketAddr, spoof: Option<Spoof>) -> io::Result<UdpSocket> {
    let socket = upstream_socket(Type::DGRAM, addr, spoof)?;
    grow_buffers(&socket, FLOW_BUFFER)?;
    socket.connect(&addr.into())?;
    Ok(socket.into())
}

/// Connection to an agent, sending `first`. With `TCP_FASTOPEN_CONNECT` it rides in
/// the SYN once a cookie is cached, and `TCP_SYNCNT` bounds how long an unreachable
/// agent can stall the client (about 7 s instead of 2 minutes).
pub async fn tcp_tunnel(agent: SocketAddr, first: &[u8]) -> io::Result<TcpStream> {
    let socket = socket(agent, Type::STREAM)?;
    let fd = socket.as_raw_fd();
    socket.set_tcp_nodelay(true)?;
    // Fast open is an optimization: hosts with net.ipv4.tcp_fastopen & 1 unset refuse it.
    let _ = set_opt(fd, libc::IPPROTO_TCP, libc::TCP_FASTOPEN_CONNECT, 1);
    set_opt(fd, libc::IPPROTO_TCP, libc::TCP_SYNCNT, 2)?;
    let stream = TcpSocket::from_std_stream(socket.into())
        .connect(agent)
        .await?;
    write_all(&stream, first).await?;
    established(&stream).await?;
    Ok(stream)
}

/// Waits for the handshake of a fast open connection, which writes do not wait for,
/// so that a failure shows here rather than in the middle of forwarding.
async fn established(stream: &TcpStream) -> io::Result<()> {
    loop {
        stream.writable().await?;
        // getpeername fails with ENOTCONN until the SYN is answered.
        let state = stream.try_io(Interest::WRITABLE, || match stream.peer_addr() {
            Err(e) if e.raw_os_error() == Some(libc::ENOTCONN) => match stream.take_error()? {
                Some(e) => Err(e),
                None => Err(io::ErrorKind::WouldBlock.into()),
            },
            result => result.map(drop),
        });
        match state {
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            result => return result,
        }
    }
}

pub async fn write_all(stream: &TcpStream, mut buf: &[u8]) -> io::Result<()> {
    while !buf.is_empty() {
        stream.writable().await?;
        match stream.try_write(buf) {
            Ok(n) => buf = &buf[n..],
            // A deferred fast open connect reports EINPROGRESS when its SYN could not
            // carry data (say, the cookie was dropped since connect).
            Err(e) if e.raw_os_error() == Some(libc::EINPROGRESS) => {}
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            Err(e) => return Err(e),
        }
    }
    Ok(())
}

pub async fn read_some(stream: &TcpStream, buf: &mut [u8]) -> io::Result<usize> {
    loop {
        stream.readable().await?;
        match stream.try_read(buf) {
            Ok(0) => return Err(io::ErrorKind::UnexpectedEof.into()),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
            result => return result,
        }
    }
}

pub async fn read_exact(stream: &TcpStream, mut buf: &mut [u8]) -> io::Result<()> {
    while !buf.is_empty() {
        let n = read_some(stream, buf).await?;
        buf = &mut buf[n..];
    }
    Ok(())
}

/// How often [`max_payload`] is measured again, in case the route changed (say, the
/// WireGuard interface came up after rustyproxy started).
pub const MTU_REFRESH: Duration = Duration::from_secs(60);

/// Largest UDP payload that reaches `peer` without IP fragmentation, from the route
/// MTU (the WireGuard interface MTU on a typical setup).
pub fn max_payload(peer: SocketAddr) -> usize {
    let peer = crate::proto::unmap(peer);
    let probe = || {
        let socket = socket(peer, Type::DGRAM)?;
        socket.connect(&peer.into())?;
        let (level, name, overhead) = if peer.is_ipv4() {
            (libc::IPPROTO_IP, libc::IP_MTU, 20 + 8)
        } else {
            (libc::IPPROTO_IPV6, libc::IPV6_MTU, 40 + 8)
        };
        let mut mtu: c_int = 0;
        let mut len = size_of::<c_int>() as libc::socklen_t;
        // SAFETY: `mtu` and `len` are valid out-pointers of the advertised size.
        let ret = unsafe {
            libc::getsockopt(
                socket.as_raw_fd(),
                level,
                name,
                (&raw mut mtu).cast(),
                &raw mut len,
            )
        };
        if ret != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok::<_, io::Error>(usize::try_from(mtu).unwrap_or(0).saturating_sub(overhead))
    };
    // 1280 is the IPv6 minimum MTU, safe on any path.
    probe().unwrap_or(1280 - 48)
}
