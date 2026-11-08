//! Runs an edge and an agent on loopback and measures them under a fixed set of loads.

use std::io::{self, Write};
use std::net::{SocketAddr, TcpListener, UdpSocket};
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::thread;
use std::time::Duration;

use crate::{Options, tcp_echo, tcp_load, udp_echo, udp_load};

struct Proxy(Child);

impl Drop for Proxy {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

impl Proxy {
    fn cpu(&self) -> io::Result<Duration> {
        let stat = std::fs::read_to_string(format!("/proc/{}/stat", self.0.id()))?;
        // utime and stime, counted after the command name, which may hold spaces.
        let (_, fields) = stat.rsplit_once(')').expect("a stat line");
        let fields: Vec<u64> = fields
            .split_whitespace()
            .map(|field| field.parse().unwrap_or(0))
            .collect();
        let ticks = fields[11] + fields[12];
        // SAFETY: sysconf has no preconditions.
        let hz = unsafe { libc::sysconf(libc::_SC_CLK_TCK) } as u64;
        Ok(Duration::from_millis(ticks * 1000 / hz))
    }
}

fn free_port() -> io::Result<SocketAddr> {
    loop {
        let addr = TcpListener::bind("127.0.0.1:0")?.local_addr()?;
        if UdpSocket::bind(addr).is_ok() {
            return Ok(addr);
        }
    }
}

/// Hands `config` over through stdin.
fn start(binary: &Path, config: &str) -> io::Result<Proxy> {
    let mut proxy = Proxy(
        Command::new(binary)
            .arg("/dev/stdin")
            .env("RUSTYPROXY_LOG", "warn")
            .stdin(Stdio::piped())
            .spawn()?,
    );
    if let Some(mut stdin) = proxy.0.stdin.take() {
        stdin.write_all(config.as_bytes())?;
    }
    Ok(proxy)
}

pub fn run(binary: &Path, o: &Options) -> io::Result<()> {
    let backend = free_port()?;
    let listen = free_port()?;
    let tunnel = free_port()?;
    thread::spawn(move || udp_echo(backend, 4));
    thread::spawn(move || tcp_echo(backend));

    let mut agent = start(
        binary,
        &format!(
            r#"{{"role":"agent","tunnels":{{"t":{{"address":"{tunnel}","services":["b"]}}}},
                "services":[
                {{"id":"b","protocol":"tcp","upstreams":[{{"address":"{backend}"}}]}},
                {{"id":"b","protocol":"udp","upstreams":[{{"address":"{backend}"}}]}}]}}"#
        ),
    )?;
    let mut edge = start(
        binary,
        &format!(
            r#"{{"role":"edge","agents":{{"a":"{tunnel}"}},"services":[
                {{"id":"b","protocol":"tcp","listen":["{listen}"]}},
                {{"id":"b","protocol":"udp","listen":["{listen}"]}}]}}"#
        ),
    )?;
    thread::sleep(Duration::from_millis(300));
    for proxy in [&mut agent, &mut edge] {
        if let Some(status) = proxy.0.try_wait()? {
            return Err(io::Error::other(format!("rustyproxy exited: {status}")));
        }
    }

    let secs = o.secs;
    let case = |flows, size, pps, threads| Options {
        flows,
        size,
        pps,
        secs,
        threads,
    };
    let cases: [(&str, bool, Options); 8] = [
        ("tcp bulk, 1 connection", false, case(1, 1 << 16, 0, 1)),
        ("tcp bulk, 8 connections", false, case(8, 1 << 16, 0, 1)),
        ("tcp 200 players, 20 msg/s", false, case(200, 100, 20, 1)),
        ("udp 1 flow, 100k pkt/s", true, case(1, 1200, 100_000, 1)),
        ("udp 500 players, 66 pkt/s", true, case(500, 300, 66, 4)),
        ("udp 2000 players, 30 pkt/s", true, case(2000, 100, 30, 4)),
        ("udp bulk, 1 flow", true, case(1, 1200, 0, 1)),
        ("udp bulk, 8 flows", true, case(8, 1200, 0, 8)),
    ];
    // Warm-up and drain cost next to nothing, so CPU time is spread over the
    // measured seconds only.
    for (name, udp, options) in cases {
        let (edge_before, agent_before) = (edge.cpu()?, agent.cpu()?);
        let result = if udp {
            udp_load(listen, &options)
        } else {
            tcp_load(listen, &options)
        }?;
        let edge_cpu = edge.cpu()?.saturating_sub(edge_before).as_secs_f64() / secs as f64;
        let agent_cpu = agent.cpu()?.saturating_sub(agent_before).as_secs_f64() / secs as f64;
        println!("{name:28} {result} edge_cpu={edge_cpu:.2} agent_cpu={agent_cpu:.2}");
    }
    Ok(())
}
