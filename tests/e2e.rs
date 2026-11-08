//! Runs a real edge and agent on loopback and checks what upstreams and clients see.

use std::collections::HashSet;
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{Ipv6Addr, SocketAddr, TcpListener, TcpStream, UdpSocket};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU16, Ordering::Relaxed};
use std::sync::{Arc, Mutex, PoisonError, mpsc};
use std::thread;
use std::time::{Duration, Instant};

const TIMEOUT: Duration = Duration::from_secs(5);
/// A Minecraft status ping, which the pong echoes.
const PING: [u8; 10] = [9, 1, 1, 2, 3, 4, 5, 6, 7, 8];

/// Held while probing ports and while spawning: a child keeps copies of the probe
/// sockets until it executes the proxy, which then finds their ports taken.
static FORK: Mutex<()> = Mutex::new(());

struct Proxy {
    child: Child,
    config: PathBuf,
    log: mpsc::Receiver<String>,
}

impl Proxy {
    /// Waits until the proxy logs a line containing `text`, and returns it.
    fn wait_for(&self, text: &str) -> String {
        let deadline = Instant::now() + TIMEOUT;
        loop {
            let left = deadline.saturating_duration_since(Instant::now());
            let line = self
                .log
                .recv_timeout(left)
                .unwrap_or_else(|_| panic!("proxy never logged {text:?}"));
            if line.contains(text) {
                return line;
            }
        }
    }

    /// Replaces the configuration file and asks the proxy to reload it.
    fn reload(&self, config: &str) {
        std::fs::write(&self.config, config).unwrap();
        // SAFETY: plain syscall on our own child.
        let sent = unsafe { libc::kill(self.child.id() as i32, libc::SIGHUP) };
        assert_eq!(sent, 0);
    }
}

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
        // Released, a panic aborts the proxy; here it only ends its thread, and the
        // others could carry the test.
        if !thread::panicking() {
            assert!(
                !self.log.try_iter().any(|line| line.contains("panicked")),
                "the proxy panicked"
            );
        }
    }
}

/// Starts the proxy and waits until it logs `ready`.
fn spawn(config: &str, ready: &str) -> Proxy {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let path = PathBuf::from(env!("CARGO_TARGET_TMPDIR")).join(format!(
        "e2e-{}-{}.json",
        std::process::id(),
        NEXT.fetch_add(1, Relaxed)
    ));
    std::fs::write(&path, config).unwrap();
    let forking = FORK.lock().unwrap_or_else(PoisonError::into_inner);
    let mut child = Command::new(env!("CARGO_BIN_EXE_rustyproxy"))
        .arg(&path)
        .env("RUSTYPROXY_LOG", "debug")
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    drop(forking);
    let stderr = child.stderr.take().unwrap();
    let (tx, log) = mpsc::channel();
    thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            eprintln!("{line}");
            let _ = tx.send(line);
        }
    });
    let proxy = Proxy {
        child,
        config: path,
        log,
    };
    proxy.wait_for(ready);
    proxy
}

/// A port free for both TCP and UDP on `ip`, below the ephemeral range: the kernel
/// does not hand it to another test's socket before the proxy binds it. Each test
/// process takes 50, of which the suite uses about 40.
fn free_port(ip: &str) -> SocketAddr {
    static NEXT: AtomicU16 = AtomicU16::new(0);
    let base = 20_000 + (std::process::id() % 200) as u16 * 50;
    loop {
        let addr: SocketAddr = format!("{ip}:{}", base + NEXT.fetch_add(1, Relaxed))
            .parse()
            .unwrap();
        let _forking = FORK.lock().unwrap_or_else(PoisonError::into_inner);
        if TcpListener::bind(addr).is_ok() && UdpSocket::bind(addr).is_ok() {
            return addr;
        }
    }
}

fn ipv6_available() -> bool {
    TcpListener::bind((Ipv6Addr::LOCALHOST, 0)).is_ok()
}

struct Setup {
    agent: Proxy,
    edge: Proxy,
    tunnel: SocketAddr,
}

/// `edge_services` and `agent_services` are JSON arrays of services.
fn setup(ip: &str, edge_services: &str, agent_services: &str) -> Setup {
    setup_with(
        ip,
        edge_services,
        &format!(r#""services":{agent_services}"#),
    )
}

/// `agent` holds the agent's settings besides its role and tunnel.
fn setup_with(ip: &str, edge_services: &str, agent: &str) -> Setup {
    let tunnel = free_port(ip);
    let agent = spawn(&agent_config(tunnel, agent), "listening on");
    let edge = spawn(&edge_config(tunnel, edge_services), "listening on");
    Setup {
        agent,
        edge,
        tunnel,
    }
}

/// An edge with a single agent.
/// Three lanes, which spread clients and the agent's workers; the tests that build
/// their own edge have the default one.
fn edge_config(tunnel: SocketAddr, services: &str) -> String {
    format!(
        r#"{{"role":"edge","agents":{{"a":"{tunnel}"}},"udp_threads":3,"services":{services}}}"#
    )
}

/// An agent with a single tunnel, for all the services of `settings`.
fn agent_config(tunnel: SocketAddr, settings: &str) -> String {
    let parsed: serde_json::Value = serde_json::from_str(&format!("{{{settings}}}")).unwrap();
    let ids: Vec<_> = (parsed["services"].as_array().unwrap().iter())
        .map(|service| service["id"].to_string())
        .collect();
    format!(
        r#"{{"role":"agent","tunnels":{{"t":{{"address":"{tunnel}","services":[{}]}}}},
            "udp_timeout_secs":2,{settings}}}"#,
        ids.join(",")
    )
}

/// Writes `tag` to every connection, then echoes.
fn tcp_echo(ip: &str, tag: &'static [u8]) -> SocketAddr {
    let listener = TcpListener::bind(format!("{ip}:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    thread::spawn(move || {
        for stream in listener.incoming() {
            let Ok(mut stream) = stream else { continue };
            thread::spawn(move || {
                let mut buf = vec![0; 65536];
                let _ = stream.write_all(tag);
                while let Ok(n @ 1..) = stream.read(&mut buf) {
                    if stream.write_all(&buf[..n]).is_err() {
                        break;
                    }
                }
            });
        }
    });
    addr
}

/// Accepts one connection and sends back everything it receives until EOF.
fn tcp_capture(ip: &str) -> (SocketAddr, mpsc::Receiver<Vec<u8>>) {
    let listener = TcpListener::bind(format!("{ip}:0")).unwrap();
    let addr = listener.local_addr().unwrap();
    let (tx, captured) = mpsc::channel();
    thread::spawn(move || {
        let (mut stream, _) = listener.accept().unwrap();
        stream.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut data = Vec::new();
        stream.read_to_end(&mut data).unwrap();
        let _ = tx.send(data);
    });
    (addr, captured)
}

fn udp_echo(ip: &str) -> SocketAddr {
    let socket = UdpSocket::bind(format!("{ip}:0")).unwrap();
    let addr = socket.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = vec![0; 65536];
        while let Ok((n, peer)) = socket.recv_from(&mut buf) {
            let _ = socket.send_to(&buf[..n], peer);
        }
    });
    addr
}

fn connect(addr: SocketAddr) -> TcpStream {
    let stream = TcpStream::connect_timeout(&addr, TIMEOUT).unwrap();
    stream.set_read_timeout(Some(TIMEOUT)).unwrap();
    stream
}

fn assert_tcp_echo(addr: SocketAddr, len: usize) {
    let mut stream = connect(addr);
    let data: Vec<u8> = (0..len).map(|i| (i * 7 + i / 251) as u8).collect();
    let mut reader = stream.try_clone().unwrap();
    let expected = data.clone();
    let reading = thread::spawn(move || {
        let mut received = vec![0; expected.len()];
        reader.read_exact(&mut received).unwrap();
        assert!(received == expected, "echoed bytes differ");
    });
    stream.write_all(&data).unwrap();
    // Half-closed right away: the echo must still come back in full.
    stream.shutdown(std::net::Shutdown::Write).unwrap();
    reading.join().unwrap();
    assert_eq!(
        stream.read(&mut [0; 1]).unwrap(),
        0,
        "expected EOF after half-close"
    );
}

fn udp_exchange(socket: &UdpSocket, to: SocketAddr, payload: &[u8]) -> Vec<u8> {
    socket
        .set_read_timeout(Some(Duration::from_millis(200)))
        .unwrap();
    let mut buf = vec![0; 65536];
    // Late replies to an earlier exchange would pass for this one's.
    socket.set_nonblocking(true).unwrap();
    while socket.recv(&mut buf).is_ok() {}
    socket.set_nonblocking(false).unwrap();
    for _ in 0..25 {
        socket.send_to(payload, to).unwrap();
        if let Ok(n) = socket.recv(&mut buf) {
            return buf[..n].to_vec();
        }
    }
    panic!("no UDP reply from {to}");
}

fn tcp_services(id: &str, listen: SocketAddr, upstreams: &str) -> (String, String) {
    (
        format!(r#"[{{"id":"{id}","protocol":"tcp","listen":["{listen}"]}}]"#),
        format!(r#"[{{"id":"{id}","protocol":"tcp","upstreams":{upstreams}}}]"#),
    )
}

#[test]
fn tcp_round_trip() {
    let backend = tcp_echo("127.0.0.1", b"");
    let listen = free_port("127.0.0.1");
    let (edge, agent) = tcp_services("echo", listen, &format!(r#"[{{"address":"{backend}"}}]"#));
    let _setup = setup("127.0.0.1", &edge, &agent);
    assert_tcp_echo(listen, 11);
    assert_tcp_echo(listen, 32 << 20);
    let clients: Vec<_> = (0..16)
        .map(|_| thread::spawn(move || assert_tcp_echo(listen, 1 << 20)))
        .collect();
    for client in clients {
        client.join().unwrap();
    }
}

#[test]
fn tcp_round_trip_ipv6() {
    if !ipv6_available() {
        return;
    }
    let backend = tcp_echo("[::1]", b"");
    let listen = free_port("[::1]");
    let (edge, agent) = tcp_services("echo6", listen, &format!(r#"[{{"address":"{backend}"}}]"#));
    let _setup = setup("[::1]", &edge, &agent);
    assert_tcp_echo(listen, 1 << 20);
}

#[test]
fn tcp_fails_over_to_next_priority() {
    let [high, also, low] = [b"h", b"a", b"l"].map(|tag| tcp_echo("127.0.0.1", tag));
    let dead = free_port("127.0.0.1");
    let listen = free_port("127.0.0.1");
    let upstreams = format!(
        r#"[{{"address":"{low}","priority":1}},{{"address":"{dead}","priority":10}},
            {{"address":"{high}","priority":5}},{{"address":"{also}","priority":5}}]"#
    );
    let (edge, agent) = tcp_services("failover", listen, &upstreams);
    let _setup = setup("127.0.0.1", &edge, &agent);
    // Past the dead upstream, the two of priority 5 take turns.
    let mut tags = [(); 2].map(|()| read_byte(&mut connect(listen)));
    tags.sort_unstable();
    assert_eq!(tags, [b'a', b'h']);
}

#[test]
fn tcp_proxy_protocol() {
    let (backend, captured) = tcp_capture("127.0.0.1");
    let listen = free_port("127.0.0.1");
    let upstreams = format!(r#"[{{"address":"{backend}","proxy_protocol":"v1"}}]"#);
    let (edge, agent) = tcp_services("pp", listen, &upstreams);
    let _setup = setup("127.0.0.1", &edge, &agent);
    let mut client = connect(listen);
    let client_port = client.local_addr().unwrap().port();
    client.write_all(b"hello").unwrap();
    client.shutdown(std::net::Shutdown::Write).unwrap();
    let expected = format!(
        "PROXY TCP4 127.0.0.1 127.0.0.1 {client_port} {}\r\nhello",
        listen.port()
    );
    assert_eq!(captured.recv_timeout(TIMEOUT).unwrap(), expected.as_bytes());
}

fn varint(out: &mut Vec<u8>, mut value: u32) {
    while value >= 0x80 {
        out.push(value as u8 | 0x80);
        value >>= 7;
    }
    out.push(value as u8);
}

fn handshake(host: &str, state: u32) -> Vec<u8> {
    let mut body = vec![0];
    varint(&mut body, 772);
    varint(&mut body, host.len() as u32);
    body.extend_from_slice(host.as_bytes());
    body.extend_from_slice(&25565u16.to_be_bytes());
    varint(&mut body, state);
    let mut packet = Vec::new();
    varint(&mut packet, body.len() as u32);
    packet.extend_from_slice(&body);
    packet
}

#[test]
fn minecraft_routes_by_hostname() {
    let (lobby, lobby_data) = tcp_capture("127.0.0.1");
    let (survival, survival_data) = tcp_capture("127.0.0.1");
    let (listen, dead) = (free_port("127.0.0.1"), free_port("127.0.0.1"));
    // The edge parses the handshake too, before handing it over.
    let edge = format!(r#"[{{"id":"mc","protocol":"minecraft","listen":["{listen}"]}}]"#);
    let agent = format!(
        r#"[{{"id":"mc","protocol":"minecraft","hosts":{{
            "lobby.example.com":[{{"address":"{lobby}"}}],
            "Survival.Example.com.":[{{"address":"{survival}"}}],
            "down.example.com":[{{"address":"{dead}"}}]}}}}]"#
    );
    let _setup = setup("127.0.0.1", &edge, &agent);

    for (host, captured) in [
        ("LOBBY.example.com", lobby_data),
        ("survival.example.com.\0FML3\0", survival_data),
    ] {
        let mut sent = handshake(host, 2);
        sent.extend_from_slice(&[5, 0, 3, b'b', b'o', b'b']);
        let mut client = connect(listen);
        // Split writes exercise reassembly of the handshake.
        client.write_all(&sent[..3]).unwrap();
        thread::sleep(Duration::from_millis(50));
        client.write_all(&sent[3..]).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(captured.recv_timeout(TIMEOUT).unwrap(), sent);
    }

    for (host, reason) in [
        ("unknown.example.com", "Unknown server address"),
        ("down.example.com", "Server unavailable"),
    ] {
        let reply = minecraft_reply(listen, &handshake(host, 2));
        assert!(
            String::from_utf8_lossy(&reply).contains(reason),
            "{reply:?}"
        );
    }
    let reply = minecraft_reply(listen, &status_ping("unknown.example.com"));
    assert!(
        String::from_utf8_lossy(&reply)
            .contains(r#""description":{"text":"Unknown server address"}"#)
    );
    assert!(reply.ends_with(&PING), "{reply:?}");
}

/// What a client asking for the server list status sends, ping included.
fn status_ping(host: &str) -> Vec<u8> {
    let mut sent = handshake(host, 1);
    sent.extend_from_slice(&[1, 0]);
    sent.extend_from_slice(&PING);
    sent
}

#[test]
fn minecraft_wildcard_host() {
    let (named, named_data) = tcp_capture("127.0.0.1");
    let (fallback, fallback_data) = tcp_capture("127.0.0.1");
    let listen = free_port("127.0.0.1");
    let edge = format!(r#"[{{"id":"mc","protocol":"tcp","listen":["{listen}"]}}]"#);
    let agent = format!(
        r#"[{{"id":"mc","protocol":"minecraft","hosts":{{
            "play.example.com":[{{"address":"{named}"}}],
            "*":[{{"address":"{fallback}"}}]}}}}]"#
    );
    let _setup = setup("127.0.0.1", &edge, &agent);
    for (host, captured) in [
        ("play.example.com", named_data),
        ("203.0.113.7", fallback_data),
    ] {
        let sent = handshake(host, 1);
        let mut client = connect(listen);
        client.write_all(&sent).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(captured.recv_timeout(TIMEOUT).unwrap(), sent, "{host}");
    }
}

#[test]
fn udp_round_trip() {
    let backend = udp_echo("127.0.0.1");
    let listen = free_port("127.0.0.1");
    let edge = format!(r#"[{{"id":"game","protocol":"udp","listen":["{listen}"]}}]"#);
    let agent =
        format!(r#"[{{"id":"game","protocol":"udp","upstreams":[{{"address":"{backend}"}}]}}]"#);
    let _setup = setup("127.0.0.1", &edge, &agent);

    let clients: Vec<_> = (0..8u8)
        .map(|n| {
            thread::spawn(move || {
                let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
                for size in [1, 100, 1400, 8000, 65000] {
                    let payload: Vec<u8> = (0..size).map(|i: u32| (i as u8) ^ n).collect();
                    assert_eq!(udp_exchange(&socket, listen, &payload), payload);
                }
            })
        })
        .collect();
    for client in clients {
        client.join().unwrap();
    }
}

/// Runs `spawn` with this thread on a single CPU, which the processes it starts
/// inherit: as on an edge with one CPU.
fn on_one_cpu<T>(spawn: impl FnOnce() -> T) -> T {
    // SAFETY: plain syscalls on this thread's own CPU sets.
    unsafe {
        let mut all = std::mem::zeroed::<libc::cpu_set_t>();
        let size = size_of::<libc::cpu_set_t>();
        assert_eq!(libc::sched_getaffinity(0, size, &raw mut all), 0);
        let first = (0..libc::CPU_SETSIZE as usize).find(|&cpu| libc::CPU_ISSET(cpu, &all));
        let mut one = std::mem::zeroed::<libc::cpu_set_t>();
        libc::CPU_SET(first.unwrap(), &mut one);
        assert_eq!(libc::sched_setaffinity(0, size, &raw const one), 0);
        let spawned = spawn();
        assert_eq!(libc::sched_setaffinity(0, size, &raw const all), 0);
        spawned
    }
}

#[test]
fn udp_on_one_cpu() {
    // The edge's lanes then carry both ways on one thread each.
    let backend = udp_echo("127.0.0.1");
    let listen = free_port("127.0.0.1");
    let edge = format!(r#"[{{"id":"game","protocol":"udp","listen":["{listen}"]}}]"#);
    let agent =
        format!(r#"[{{"id":"game","protocol":"udp","upstreams":[{{"address":"{backend}"}}]}}]"#);
    let _setup = on_one_cpu(|| setup("127.0.0.1", &edge, &agent));
    for client in [(); 4].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap()) {
        assert_eq!(udp_exchange(&client, listen, b"x"), b"x");
    }
}

#[test]
fn udp_keeps_the_order_of_each_flow() {
    // Interleaved, the clients' datagrams share tunnel datagrams, which the agent
    // regroups by flow. Few enough for the echo's buffer.
    let backend = udp_echo("127.0.0.1");
    let listen = free_port("127.0.0.1");
    let edge = format!(r#"[{{"id":"game","protocol":"udp","listen":["{listen}"]}}]"#);
    let agent =
        format!(r#"[{{"id":"game","protocol":"udp","upstreams":[{{"address":"{backend}"}}]}}]"#);
    let _setup = setup("127.0.0.1", &edge, &agent);
    let clients = [(); 4].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
    let sent: Vec<_> = (0..40u8).map(|seq| vec![seq]).collect();
    for datagram in &sent {
        for client in &clients {
            client.send_to(datagram, listen).unwrap();
        }
    }
    for client in &clients {
        client.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut buf = [0; 2];
        let received: Vec<_> = sent
            .iter()
            .map(|_| {
                let n = client.recv(&mut buf).unwrap();
                buf[..n].to_vec()
            })
            .collect();
        assert_eq!(received, sent);
    }
}

/// Whether this kernel lets processes set io_uring up as the agent does, with
/// `IORING_SETUP_SUBMIT_ALL`. On a thread of its own: the kernel tears a closed ring
/// down later, and interrupts its creator's system calls to tell it.
fn io_uring_allowed() -> bool {
    let probe = || {
        // The kernel's io_uring_params, flags third.
        let mut params = [0u32; 30];
        params[2] = 1 << 7;
        // SAFETY: `params` is as large as the kernel's struct.
        let fd = unsafe { libc::syscall(libc::SYS_io_uring_setup, 1, params.as_mut_ptr()) };
        // SAFETY: closes the ring just created, if any.
        fd >= 0 && unsafe { libc::close(fd as i32) } == 0
    };
    thread::spawn(probe).join().unwrap()
}

#[test]
fn udp_with_and_without_io_uring() {
    // Players send a datagram at a time, which the agent sends and receives through
    // io_uring when it can; a burst makes a busy flow, which takes many at once.
    for io_uring in [true, false] {
        let backend = udp_echo("127.0.0.1");
        let listen = free_port("127.0.0.1");
        let edge = format!(r#"[{{"id":"game","protocol":"udp","listen":["{listen}"]}}]"#);
        let agent = format!(
            r#""udp_io_uring":{io_uring},"services":[
                {{"id":"game","protocol":"udp","upstreams":[{{"address":"{backend}"}}]}}]"#
        );
        let setup = setup_with("127.0.0.1", &edge, &agent);
        if io_uring && io_uring_allowed() {
            setup.agent.wait_for("io_uring in use");
        }
        let players = [(); 8].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
        for (n, player) in players.iter().enumerate() {
            let payload = vec![n as u8; 100 + n];
            assert_eq!(udp_exchange(player, listen, &payload), payload);
        }
        let burst: Vec<_> = (0..100u8).map(|i| vec![i; 500]).collect();
        let client = &players[0];
        for datagram in &burst {
            client.send_to(datagram, listen).unwrap();
        }
        client.set_read_timeout(Some(TIMEOUT)).unwrap();
        let mut buf = [0; 1000];
        for datagram in &burst {
            let n = client.recv(&mut buf).unwrap();
            assert_eq!(&buf[..n], datagram);
        }
    }
}

#[test]
fn udp_fails_over_to_next_priority() {
    let (high, low) = (udp_echo("127.0.0.1"), udp_port_echo());
    let dead = free_port("127.0.0.1");
    let listen = free_port("127.0.0.1");
    let edge = format!(r#"[{{"id":"game","protocol":"udp","listen":["{listen}"]}}]"#);
    let agent = format!(
        r#"[{{"id":"game","protocol":"udp","upstreams":[{{"address":"{low}","priority":1}},
            {{"address":"{dead}","priority":10}},{{"address":"{high}","priority":5}}]}}]"#
    );
    let _setup = setup("127.0.0.1", &edge, &agent);
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(udp_exchange(&socket, listen, b"ping"), b"ping");
}

#[test]
fn udp_dual_stack_listener() {
    if !ipv6_available() {
        return;
    }
    let backend = udp_echo("127.0.0.1");
    let listen: SocketAddr = format!("[::]:{}", free_port("127.0.0.1").port())
        .parse()
        .unwrap();
    let edge = format!(r#"[{{"id":"game","protocol":"udp","listen":["{listen}"]}}]"#);
    let agent =
        format!(r#"[{{"id":"game","protocol":"udp","upstreams":[{{"address":"{backend}"}}]}}]"#);
    let _setup = setup("127.0.0.1", &edge, &agent);
    for client in ["127.0.0.1:0", "[::1]:0"] {
        let socket = UdpSocket::bind(client).unwrap();
        let to: SocketAddr = if client.starts_with('[') {
            format!("[::1]:{}", listen.port())
        } else {
            format!("127.0.0.1:{}", listen.port())
        }
        .parse()
        .unwrap();
        assert_eq!(udp_exchange(&socket, to, b"ping"), b"ping");
    }
}

#[test]
fn udp_proxy_protocol_v2() {
    let backend = UdpSocket::bind("127.0.0.1:0").unwrap();
    backend.set_read_timeout(Some(TIMEOUT)).unwrap();
    let backend_addr = backend.local_addr().unwrap();
    // A wildcard listener, reached at another of the host's addresses.
    let port = free_port("127.0.0.1").port();
    let listen = SocketAddr::from(([127, 0, 0, 2], port));
    let edge = format!(r#"[{{"id":"pp","protocol":"udp","listen":["0.0.0.0:{port}"]}}]"#);
    let agent = format!(
        r#"[{{"id":"pp","protocol":"udp","upstreams":[{{"address":"{backend_addr}","proxy_protocol":"v2"}}]}}]"#
    );
    let _setup = setup("127.0.0.1", &edge, &agent);
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    // Connected, so that a reply from any other source address is dropped.
    client.connect(listen).unwrap();
    let client_port = client.local_addr().unwrap().port();
    client.send(b"query").unwrap();
    let mut buf = [0; 2048];
    let (n, flow) = backend.recv_from(&mut buf).unwrap();
    let mut expected =
        b"\r\n\r\n\0\r\nQUIT\n\x21\x12\x00\x0c\x7f\x00\x00\x01\x7f\x00\x00\x02".to_vec();
    expected.extend_from_slice(&client_port.to_be_bytes());
    expected.extend_from_slice(&port.to_be_bytes());
    expected.extend_from_slice(b"query");
    assert_eq!(&buf[..n], expected);
    backend.send_to(b"reply", flow).unwrap();
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    let n = client.recv(&mut buf).unwrap();
    assert_eq!(&buf[..n], b"reply");
}

#[test]
fn udp_flow_expires_and_reopens() {
    let backend = UdpSocket::bind("127.0.0.1:0").unwrap();
    backend.set_read_timeout(Some(TIMEOUT)).unwrap();
    let backend_addr = backend.local_addr().unwrap();
    let listen = free_port("127.0.0.1");
    let edge = format!(r#"[{{"id":"t","protocol":"udp","listen":["{listen}"]}}]"#);
    let agent =
        format!(r#"[{{"id":"t","protocol":"udp","upstreams":[{{"address":"{backend_addr}"}}]}}]"#);
    let _setup = setup("127.0.0.1", &edge, &agent);
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    client.set_read_timeout(Some(TIMEOUT)).unwrap();
    let mut buf = [0; 64];
    client.send_to(b"a", listen).unwrap();
    let (_, first) = backend.recv_from(&mut buf).unwrap();
    // udp_timeout_secs is 2 and the sweep runs every second: busy past that, a flow
    // keeps its upstream socket and its replies.
    for _ in 0..5 {
        thread::sleep(Duration::from_millis(500));
        client.send_to(b"b", listen).unwrap();
        let (_, same) = backend.recv_from(&mut buf).unwrap();
        assert_eq!(first, same, "one client maps to one upstream socket");
        backend.send_to(b"r", same).unwrap();
        assert_eq!(client.recv(&mut buf).unwrap(), 1);
    }
    thread::sleep(Duration::from_millis(3500));
    client.send_to(b"c", listen).unwrap();
    let (_, reopened) = backend.recv_from(&mut buf).unwrap();
    assert_ne!(first, reopened, "idle flow should have been closed");
}

fn read_byte(stream: &mut TcpStream) -> u8 {
    let mut byte = [0];
    stream.read_exact(&mut byte).unwrap();
    byte[0]
}

#[test]
fn agent_reloads_without_dropping_connections() {
    let (a, b) = (tcp_echo("127.0.0.1", b"a"), tcp_echo("127.0.0.1", b"b"));
    let listen = free_port("127.0.0.1");
    let (edge, agent) = tcp_services("reload", listen, &format!(r#"[{{"address":"{a}"}}]"#));
    let setup = setup("127.0.0.1", &edge, &agent);
    let mut before = connect(listen);
    assert_eq!(read_byte(&mut before), b'a');

    let (_, agent) = tcp_services("reload", listen, &format!(r#"[{{"address":"{b}"}}]"#));
    let services = format!(r#""services":{agent}"#);
    setup.agent.reload(&agent_config(setup.tunnel, &services));
    setup.agent.wait_for("configuration reloaded");
    assert_eq!(read_byte(&mut connect(listen)), b'b');
    before.write_all(b"x").unwrap();
    assert_eq!(
        read_byte(&mut before),
        b'x',
        "open connections keep their upstream"
    );

    setup.agent.reload(r#"{"role":"agent"}"#);
    setup.agent.wait_for("reload:");
    assert_eq!(read_byte(&mut connect(listen)), b'b');
}

/// Answers every datagram with the port it came from.
fn udp_port_echo() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    let addr = socket.local_addr().unwrap();
    thread::spawn(move || {
        let mut buf = [0; 64];
        while let Ok((_, peer)) = socket.recv_from(&mut buf) {
            let _ = socket.send_to(&peer.port().to_be_bytes(), peer);
        }
    });
    addr
}

#[test]
fn udp_evicts_quiet_flows_when_full() {
    let backend = udp_port_echo();
    let listen = free_port("127.0.0.1");
    let edge = format!(r#"[{{"id":"game","protocol":"udp","listen":["{listen}"]}}]"#);
    let agent = format!(
        r#""udp_max_flows":2,"udp_threads":1,"services":[
            {{"id":"game","protocol":"udp","upstreams":[{{"address":"{backend}"}}]}}]"#
    );
    let _setup = setup_with("127.0.0.1", &edge, &agent);
    let [active, quiet, new] = [(); 3].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
    let active_port = udp_exchange(&active, listen, b"a");
    let quiet_port = udp_exchange(&quiet, listen, b"q");
    // The older flow is the active one: the quiet one goes first all the same.
    thread::sleep(Duration::from_millis(50));
    udp_exchange(&active, listen, b"a");
    udp_exchange(&new, listen, b"n");
    assert_eq!(udp_exchange(&active, listen, b"a"), active_port);
    assert_ne!(udp_exchange(&quiet, listen, b"q"), quiet_port);
}

/// An edge with the default single lane, listening for a UDP service `game`.
fn one_lane_edge(tunnel: SocketAddr, listen: SocketAddr) -> String {
    format!(
        r#"{{"role":"edge","agents":{{"a":"{tunnel}"}},"services":[
            {{"id":"game","protocol":"udp","listen":["{listen}"]}}]}}"#
    )
}

/// Whether the clients and the edge have CPUs besides the agent's, pinned to one:
/// sharing it, they never keep its thread busy enough to hand flows over. Other loads
/// can starve them too: nix/package.nix skips the tests calling this, by name.
fn spare_cpu() -> bool {
    let cpus = thread::available_parallelism().map_or(1, usize::from);
    if cpus < 2 {
        eprintln!("skipped: needs 2 CPUs to load the agent's, has {cpus}");
    }
    cpus >= 2
}

#[test]
fn udp_hands_flows_over_when_busy() {
    // On one CPU, clients sending as fast as they can keep busy the agent's thread
    // that the edge's single lane reaches: it gives some of their flows away to its
    // other threads, sockets and all, then takes them back once they close.
    if !spare_cpu() {
        return;
    }
    let backend = udp_port_echo();
    let (listen, tunnel) = (free_port("127.0.0.1"), free_port("127.0.0.1"));
    let agent = format!(
        r#""udp_threads":4,"services":[
            {{"id":"game","protocol":"udp","upstreams":[{{"address":"{backend}"}}]}}]"#
    );
    let agent = on_one_cpu(|| spawn(&agent_config(tunnel, &agent), "listening on"));
    let _edge = spawn(&one_lane_edge(tunnel, listen), "listening on");
    let thread = |line: String| line.rsplit_once(" on ").unwrap().1.to_owned();
    let clients: Arc<[UdpSocket]> = (0..16)
        .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
        .collect();
    let ports: Vec<_> = (clients.iter())
        .map(|client| udp_exchange(client, listen, b"x"))
        .collect();
    let home = thread(agent.wait_for("game: udp flow"));

    let (stop, flooding) = (Arc::new(AtomicBool::new(false)), clients.clone());
    let flood = {
        let stop = stop.clone();
        thread::spawn(move || {
            let mut buf = [0; 64];
            while !stop.load(Relaxed) {
                for client in flooding.iter() {
                    client.set_nonblocking(true).unwrap();
                    let _ = client.send_to(&buf, listen);
                    while client.recv(&mut buf).is_ok() {}
                }
            }
        })
    };
    agent.wait_for("flows handed over");
    stop.store(true, Relaxed);
    flood.join().unwrap();
    for (client, port) in clients.iter().zip(&ports) {
        assert_eq!(
            &udp_exchange(client, listen, b"x"),
            port,
            "a flow changed sockets"
        );
    }

    thread::sleep(Duration::from_millis(3500));
    for client in clients.iter() {
        udp_exchange(client, listen, b"x");
    }
    let reopened: HashSet<_> = (0..clients.len())
        .map(|_| thread(agent.wait_for("game: udp flow")))
        .collect();
    assert_eq!(reopened, HashSet::from([home]));
}

#[test]
fn udp_replies_handed_over_stay_bounded() {
    // An upstream answers the flows that the agent's busy thread gave away faster
    // than their new thread reads them: the replies go home in parcels of bounded
    // size, dropped once home is that far behind, and memory stays bounded.
    if !spare_cpu() {
        return;
    }
    let backend = UdpSocket::bind("127.0.0.1:0").unwrap();
    let (listen, tunnel) = (free_port("127.0.0.1"), free_port("127.0.0.1"));
    let agent = format!(
        r#""udp_threads":4,"services":[
            {{"id":"game","protocol":"udp","upstreams":[{{"address":"{}"}}]}}]"#,
        backend.local_addr().unwrap()
    );
    let agent = on_one_cpu(|| spawn(&agent_config(tunnel, &agent), "listening on"));
    let _edge = spawn(&one_lane_edge(tunnel, listen), "listening on");
    let stop = Arc::new(AtomicBool::new(false));
    let flood = {
        let stop = stop.clone();
        thread::spawn(move || {
            let clients: Vec<_> = (0..16)
                .map(|_| UdpSocket::bind("127.0.0.1:0").unwrap())
                .collect();
            while !stop.load(Relaxed) {
                for client in &clients {
                    let _ = client.send_to(&[0; 64], listen);
                }
            }
        })
    };
    agent.wait_for("flows handed over");
    let (mut flows, mut buf) = (HashSet::new(), [0; 64]);
    while flows.len() < 16 {
        flows.insert(backend.recv_from(&mut buf).unwrap().1);
    }
    let deadline = Instant::now() + Duration::from_secs(1);
    while Instant::now() < deadline {
        for &flow in &flows {
            let _ = backend.send_to(&[0; 1200], flow);
        }
    }
    stop.store(true, Relaxed);
    flood.join().unwrap();
    let status = std::fs::read_to_string(format!("/proc/{}/status", agent.child.id())).unwrap();
    let peak = status.lines().find_map(|line| line.strip_prefix("VmHWM:"));
    let peak: u64 = peak
        .unwrap()
        .trim()
        .trim_end_matches(" kB")
        .parse()
        .unwrap();
    assert!(peak < 100 << 10, "the agent took {peak} kB");
}

#[test]
fn udp_flow_limit_counts_all_threads() {
    // One edge lane: under light load, all its flows stay on the same of the agent's
    // four threads.
    let backend = udp_port_echo();
    let (listen, tunnel) = (free_port("127.0.0.1"), free_port("127.0.0.1"));
    let agent = format!(
        r#""udp_max_flows":3,"udp_threads":4,"services":[
            {{"id":"game","protocol":"udp","upstreams":[{{"address":"{backend}"}}]}}]"#
    );
    let _agent = spawn(&agent_config(tunnel, &agent), "listening on");
    let _edge = spawn(&one_lane_edge(tunnel, listen), "listening on");
    let clients = [(); 3].map(|()| UdpSocket::bind("127.0.0.1:0").unwrap());
    let ports: Vec<_> = clients
        .iter()
        .map(|client| udp_exchange(client, listen, b"x"))
        .collect();
    for (client, port) in clients.iter().zip(&ports) {
        assert_eq!(
            &udp_exchange(client, listen, b"x"),
            port,
            "a flow was evicted"
        );
    }
}

#[test]
fn udp_flow_limit_reached_by_other_threads() {
    // Each of the three edge lanes has its own agent thread: with a single flow
    // allowed, most clients reach a thread that has none to evict.
    let backend = udp_port_echo();
    let listen = free_port("127.0.0.1");
    let edge = format!(r#"[{{"id":"game","protocol":"udp","listen":["{listen}"]}}]"#);
    let agent = format!(
        r#""udp_max_flows":1,"udp_threads":3,"services":[
            {{"id":"game","protocol":"udp","upstreams":[{{"address":"{backend}"}}]}}]"#
    );
    let _setup = setup_with("127.0.0.1", &edge, &agent);
    for _ in 0..16 {
        udp_exchange(&UdpSocket::bind("127.0.0.1:0").unwrap(), listen, b"x");
    }
}

/// Reads everything a Minecraft client gets back after sending `sent`.
fn minecraft_reply(addr: SocketAddr, sent: &[u8]) -> Vec<u8> {
    let mut client = connect(addr);
    client.write_all(sent).unwrap();
    let mut reply = Vec::new();
    client.read_to_end(&mut reply).unwrap();
    reply
}

#[test]
fn edge_routes_to_several_agents() {
    let (lobby, lobby_data) = tcp_capture("127.0.0.1");
    let (survival, survival_data) = tcp_capture("127.0.0.1");
    let (echo, ports) = (udp_echo("127.0.0.1"), udp_port_echo());
    let agent = |upstream: SocketAddr, udp: SocketAddr| {
        let tunnel = free_port("127.0.0.1");
        let services = format!(
            r#""services":[
                {{"id":"mc","protocol":"minecraft","hosts":{{"*":[{{"address":"{upstream}"}}]}}}},
                {{"id":"game","protocol":"udp","upstreams":[{{"address":"{udp}"}}]}}]"#
        );
        (
            spawn(&agent_config(tunnel, &services), "listening on"),
            tunnel,
        )
    };
    let ((_a, a), (_b, b)) = (agent(lobby, echo), agent(survival, ports));
    let (mc, game_a, game_b) = (
        free_port("127.0.0.1"),
        free_port("127.0.0.1"),
        free_port("127.0.0.1"),
    );
    let _edge = spawn(
        &format!(
            r#"{{"role":"edge","agents":{{"a":"{a}","b":"{b}"}},"services":[
                {{"id":"mc","protocol":"minecraft","listen":["{mc}"],"agent":"a",
                  "hosts":{{"Survival.example.com":"b"}}}},
                {{"id":"game","protocol":"udp","listen":["{game_a}"],"agent":"a"}},
                {{"id":"game","protocol":"udp","listen":["{game_b}"],"agent":"b"}}]}}"#
        ),
        "listening on",
    );

    for (host, captured) in [
        ("survival.example.com", survival_data),
        ("lobby", lobby_data),
    ] {
        let sent = handshake(host, 2);
        let mut client = connect(mc);
        client.write_all(&sent).unwrap();
        client.shutdown(std::net::Shutdown::Write).unwrap();
        assert_eq!(captured.recv_timeout(TIMEOUT).unwrap(), sent, "{host}");
    }
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(udp_exchange(&socket, game_a, b"ping"), b"ping");
    assert_eq!(udp_exchange(&socket, game_b, b"ping").len(), 2);
}

/// Expects a connection through `addr` to be closed without a byte.
fn assert_closed(addr: SocketAddr) {
    match connect(addr).read(&mut [0]) {
        Ok(0) => {}
        Err(e) if e.kind() == std::io::ErrorKind::ConnectionReset => {}
        other => panic!("{addr}: {other:?}"),
    }
}

#[test]
fn agent_serves_each_tunnel_its_own_services() {
    // Two edges reach the agent at two addresses, as over two WireGuard links: each
    // gets the services of its own tunnel, the agent replying from that address, and
    // nothing of the other's, which it asks for all the same.
    let ids = ["one", "two"];
    let tcp = [b"1", b"2"].map(|tag| tcp_echo("127.0.0.1", tag));
    let udp = [(); 2].map(|()| udp_echo("127.0.0.1"));
    let tunnels = [free_port("127.0.0.1"), free_port("127.0.0.2")];
    let config = |first: &str, second: SocketAddr| {
        format!(
            r#"{{"role":"agent","tunnels":{{
                "first":{{"address":"{}","services":[{first}]}},
                "second":{{"address":"{second}","services":["two"]}}}},"services":[
                {{"id":"one","protocol":"tcp","upstreams":[{{"address":"{}"}}]}},
                {{"id":"one","protocol":"udp","upstreams":[{{"address":"{}"}}]}},
                {{"id":"two","protocol":"tcp","upstreams":[{{"address":"{}"}}]}},
                {{"id":"two","protocol":"udp","upstreams":[{{"address":"{}"}}]}}]}}"#,
            tunnels[0], tcp[0], udp[0], tcp[1], udp[1]
        )
    };
    let agent = spawn(&config(r#""one""#, tunnels[1]), "listening on");
    // Each edge listens for both services: `listens[edge][service]`.
    let listens = [(); 2].map(|()| [(); 2].map(|()| free_port("127.0.0.1")));
    let _edges = [0, 1].map(|edge| {
        let services: Vec<_> = (ids.iter().zip(listens[edge]))
            .flat_map(|(id, listen)| {
                ["tcp", "udp"].map(|protocol| {
                    format!(r#"{{"id":"{id}","protocol":"{protocol}","listen":["{listen}"]}}"#)
                })
            })
            .collect();
        let services = format!("[{}]", services.join(","));
        spawn(&edge_config(tunnels[edge], &services), "listening on")
    });
    let client = UdpSocket::bind("127.0.0.1:0").unwrap();
    for edge in [0, 1] {
        let (own, other) = (listens[edge][edge], listens[edge][1 - edge]);
        assert_eq!(read_byte(&mut connect(own)), b"12"[edge]);
        assert_eq!(udp_exchange(&client, own, b"x"), b"x");

        assert_closed(other);
        agent.wait_for(&format!("{}: not on this tunnel", ids[1 - edge]));
        // Its own socket: a late reply to the exchange above would pass for one.
        let probe = UdpSocket::bind("127.0.0.1:0").unwrap();
        probe.send_to(b"x", other).unwrap();
        let line = agent.wait_for(&format!("{}: udp from", ids[1 - edge]));
        assert!(line.ends_with("not on this tunnel"), "{line}");
        probe
            .set_read_timeout(Some(Duration::from_millis(200)))
            .unwrap();
        assert!(probe.recv(&mut [0; 64]).is_err(), "a reply from {other}");
    }

    // The first tunnel takes the second service too.
    agent.reload(&config(r#""one","two""#, tunnels[1]));
    agent.wait_for("configuration reloaded");
    assert_eq!(read_byte(&mut connect(listens[0][1])), b'2');
    assert_eq!(udp_exchange(&client, listens[0][1], b"x"), b"x");
    // A new address is refused, lists included.
    let moved = SocketAddr::from(([127, 0, 0, 3], tunnels[1].port()));
    agent.reload(&config(r#""one""#, moved));
    agent.wait_for("reload: tunnel addresses only change on restart");
    assert_eq!(read_byte(&mut connect(listens[0][1])), b'2');
}

#[test]
fn edge_tells_minecraft_players_when_the_agent_is_down() {
    let (listen, nobody) = (free_port("127.0.0.1"), free_port("127.0.0.1"));
    let services = format!(r#"[{{"id":"mc","protocol":"minecraft","listen":["{listen}"]}}]"#);
    let _edge = spawn(&edge_config(nobody, &services), "listening on");

    let reply = minecraft_reply(listen, &handshake("play.example.com", 2));
    assert!(String::from_utf8_lossy(&reply).contains("Server unavailable"));
    let reply = minecraft_reply(listen, &status_ping("play.example.com"));
    assert!(String::from_utf8_lossy(&reply).contains("Server unavailable"));
    assert!(reply.ends_with(&PING), "{reply:?}");
}

#[test]
fn edge_reloads_without_dropping_connections() {
    let (tcp, udp) = (tcp_echo("127.0.0.1", b""), udp_echo("127.0.0.1"));
    let [before, after, kept, added] = [(); 4].map(|()| free_port("127.0.0.1"));
    let agent = format!(
        r#"[{{"id":"echo","protocol":"tcp","upstreams":[{{"address":"{tcp}"}}]}},
            {{"id":"echo","protocol":"udp","upstreams":[{{"address":"{udp}"}}]}}]"#
    );
    let edge = format!(
        r#"[{{"id":"echo","protocol":"tcp","listen":["{before}"]}},
            {{"id":"echo","protocol":"udp","listen":["{kept}"]}}]"#
    );
    let setup = setup("127.0.0.1", &edge, &agent);
    let mut open = connect(before);
    // Accepted for sure: connections still queued when their listener closes are reset.
    open.write_all(b"x").unwrap();
    assert_eq!(read_byte(&mut open), b'x');
    let socket = UdpSocket::bind("127.0.0.1:0").unwrap();
    assert_eq!(udp_exchange(&socket, kept, b"ping"), b"ping");

    let edge = format!(
        r#"[{{"id":"echo","protocol":"tcp","listen":["{after}"]}},
            {{"id":"echo","protocol":"udp","listen":["{kept}","{added}"]}}]"#
    );
    setup.edge.reload(&edge_config(setup.tunnel, &edge));
    setup.edge.wait_for("configuration reloaded");
    open.write_all(b"x").unwrap();
    assert_eq!(read_byte(&mut open), b'x', "open connections stay");
    assert_tcp_echo(after, 100);
    assert_eq!(udp_exchange(&socket, kept, b"ping"), b"ping");
    assert_eq!(udp_exchange(&socket, added, b"ping"), b"ping");
    let deadline = Instant::now() + TIMEOUT;
    while TcpStream::connect(before).is_ok() {
        assert!(Instant::now() < deadline, "{before} still listening");
        thread::sleep(Duration::from_millis(10));
    }

    setup.edge.reload(r#"{"role":"edge"}"#);
    setup.edge.wait_for("reload:");
    assert_tcp_echo(after, 100);
}
