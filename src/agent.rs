//! Private side: terminates the tunnel and connects to the real servers.
//!
//! The configuration can be reloaded: connections and flows keep the upstream they
//! started with, new ones follow the new configuration.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::ops::Deref;
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::config::{self, AgentService, ProxyVersion, Transport};
use crate::minecraft;
use crate::net::{self, PREFACE_TIMEOUT, Spoof};
use crate::proto::{self, Header, PREFIX_LEN};
use crate::udp::{Epoll, Packer, RecvBatch, SendBatch, SendBuf};
use crate::{proxy_protocol, splice};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a failed upstream is tried only after the healthy ones.
const COOLDOWN_MS: u64 = 10_000;
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
const STATS_INTERVAL: Duration = Duration::from_secs(60);

/// What a configuration turns into.
struct Agent {
    tcp: HashMap<u32, Service<Routes>>,
    udp: HashMap<u32, Service<Pool>>,
    mark: Option<u32>,
    udp_timeout_ms: u64,
    udp_max_flows: usize,
}

/// The agent in use, replaced on reload.
type Current = Mutex<Arc<Agent>>;

struct Service<R> {
    id: String,
    routes: R,
    stats: Arc<Stats>,
}

enum Routes {
    Fixed(Pool),
    /// Minecraft, by normalized handshake hostname.
    ByHost(HashMap<String, Pool>),
}

struct Pool {
    /// Sorted by decreasing priority.
    upstreams: Box<[Arc<Upstream>]>,
    turn: AtomicUsize,
}

struct Upstream {
    addr: SocketAddr,
    priority: i32,
    proxy: Option<ProxyVersion>,
    transparent: bool,
    /// Milliseconds since start of the last failure, 0 when healthy.
    failed_at: AtomicU64,
}

/// Counters of a service, logged and reset every [`STATS_INTERVAL`]. A reload keeps
/// them for services it keeps.
#[derive(Default)]
struct Stats {
    /// Open TCP connections or UDP flows.
    active: AtomicU64,
    opened: AtomicU64,
    evicted: AtomicU64,
    /// Bytes from and to clients, on separate cache lines: each UDP direction has its
    /// own thread.
    traffic: [Padded; 2],
}

#[derive(Default)]
#[repr(align(64))]
struct Padded(AtomicU64);

/// An open connection or flow, counted as active while it lives.
struct Tracked(Arc<Stats>);

impl Tracked {
    fn new(stats: &Arc<Stats>) -> Self {
        stats.opened.fetch_add(1, Relaxed);
        stats.active.fetch_add(1, Relaxed);
        Self(stats.clone())
    }
}

impl Deref for Tracked {
    type Target = Stats;

    fn deref(&self) -> &Stats {
        &self.0
    }
}

impl Drop for Tracked {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Relaxed);
    }
}

impl Stats {
    fn log(&self, id: &str, what: &str) {
        let active = self.active.load(Relaxed);
        let [opened, evicted, up, down] = [
            &self.opened,
            &self.evicted,
            &self.traffic[0].0,
            &self.traffic[1].0,
        ]
        .map(|counter| counter.swap(0, Relaxed));
        if active + opened + evicted + up + down == 0 {
            return;
        }
        let kbps = |bytes| bytes * 8 / STATS_INTERVAL.as_secs() / 1000;
        let evicted = if evicted > 0 {
            format!(", {evicted} evicted")
        } else {
            String::new()
        };
        info!(
            "{id}: {active} {what}, {opened} new{evicted}, {} kbit/s up, {} kbit/s down",
            kbps(up),
            kbps(down)
        );
    }
}

static START: LazyLock<Instant> = LazyLock::new(Instant::now);

fn now_ms() -> u64 {
    START.elapsed().as_millis() as u64
}

/// The running agent, to reload.
pub struct Handle {
    tunnel: SocketAddr,
    current: Arc<Current>,
}

pub fn start(config: &config::Agent) -> io::Result<Handle> {
    let current = Arc::new(Mutex::new(Arc::new(Agent::new(config, None)?)));
    let listener = net::tcp_listener(config.tunnel, true)?;
    tokio::spawn(accept(listener, current.clone()));
    let tunnel = Arc::new(net::udp_bind(config.tunnel, false)?);
    let shared = Arc::new(Shared {
        epoll: Epoll::new()?,
        slots: Mutex::new(Vec::new()),
    });
    let (up_current, up_tunnel, up_shared) = (current.clone(), tunnel.clone(), shared.clone());
    crate::spawn_thread("udp-up", move || {
        edges_to_upstreams(&up_current, &up_tunnel, &up_shared)
    })?;
    crate::spawn_thread("udp-down", move || upstreams_to_edges(&tunnel, &shared))?;
    tokio::spawn(log_stats(current.clone()));
    info!("tunnel listening on {}", config.tunnel);
    Ok(Handle {
        tunnel: config.tunnel,
        current,
    })
}

impl Handle {
    pub fn reload(&self, config: &config::Agent) {
        if config.tunnel != self.tunnel {
            error!("reload: the tunnel address only changes on restart");
            return;
        }
        match Agent::new(config, Some(&crate::snapshot(&self.current))) {
            Ok(agent) => {
                *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(agent);
                info!("configuration reloaded");
            }
            Err(e) => error!("reload: {e}"),
        }
    }
}

impl Agent {
    fn new(config: &config::Agent, previous: Option<&Self>) -> io::Result<Self> {
        let mut agent = Self {
            tcp: HashMap::new(),
            udp: HashMap::new(),
            mark: config.mark,
            udp_timeout_ms: config.udp_timeout_secs.saturating_mul(1000),
            udp_max_flows: config.udp_max_flows,
        };
        for service in &config.services {
            let id = service.id().to_owned();
            let key = proto::service_key(&id);
            match service {
                AgentService::Tcp { upstreams, .. } => {
                    let stats = stats(previous.map(|agent| &agent.tcp), key);
                    let routes = Routes::Fixed(Pool::new(upstreams)?);
                    agent.tcp.insert(key, Service { id, routes, stats });
                }
                AgentService::Udp { upstreams, .. } => {
                    let stats = stats(previous.map(|agent| &agent.udp), key);
                    let routes = Pool::new(upstreams)?;
                    agent.udp.insert(key, Service { id, routes, stats });
                }
                AgentService::Minecraft { hosts, .. } => {
                    let stats = stats(previous.map(|agent| &agent.tcp), key);
                    let mut by_host = HashMap::new();
                    for (host, upstreams) in hosts {
                        by_host.insert(minecraft::normalize_host(host), Pool::new(upstreams)?);
                    }
                    let routes = Routes::ByHost(by_host);
                    agent.tcp.insert(key, Service { id, routes, stats });
                }
            }
        }
        for service in &config.services {
            info!("{}: {} service ready", service.id(), service.protocol());
        }
        Ok(agent)
    }
}

fn stats<R>(previous: Option<&HashMap<u32, Service<R>>>, key: u32) -> Arc<Stats> {
    previous
        .and_then(|services| services.get(&key))
        .map_or_else(Arc::default, |service| service.stats.clone())
}

async fn log_stats(current: Arc<Current>) {
    let mut interval = tokio::time::interval(STATS_INTERVAL);
    interval.tick().await;
    loop {
        interval.tick().await;
        let agent = crate::snapshot(&current);
        for service in agent.tcp.values() {
            service.stats.log(&service.id, "connections");
        }
        for service in agent.udp.values() {
            service.stats.log(&service.id, "flows");
        }
    }
}

impl Pool {
    fn new(upstreams: &[config::Upstream]) -> io::Result<Self> {
        let mut resolved = Vec::new();
        for upstream in upstreams {
            let addrs = upstream
                .address
                .to_socket_addrs()
                .map_err(|e| io::Error::new(e.kind(), format!("{}: {e}", upstream.address)))?;
            resolved.extend(addrs.map(|addr| {
                Arc::new(Upstream {
                    addr: proto::unmap(addr),
                    priority: upstream.priority,
                    proxy: upstream.proxy_protocol,
                    transparent: upstream.transparent,
                    failed_at: AtomicU64::new(0),
                })
            }));
        }
        resolved.sort_by_key(|upstream| std::cmp::Reverse(upstream.priority));
        Ok(Self {
            upstreams: resolved.into(),
            turn: AtomicUsize::new(0),
        })
    }

    /// Upstreams to try in order: by priority, rotating among equals, recently failed
    /// ones last. Transparent upstreams must match the client's address family.
    fn candidates(&self, client: SocketAddr) -> Vec<&Arc<Upstream>> {
        let turn = self.turn.fetch_add(1, Relaxed);
        let now = now_ms();
        let mut ordered = Vec::with_capacity(self.upstreams.len());
        for group in self.upstreams.chunk_by(|a, b| a.priority == b.priority) {
            let (head, tail) = group.split_at(turn % group.len());
            ordered.extend(
                tail.iter()
                    .chain(head)
                    .filter(|u| !u.transparent || u.addr.is_ipv4() == client.is_ipv4()),
            );
        }
        ordered.sort_by_key(|upstream| !upstream.healthy(now));
        ordered
    }
}

impl Upstream {
    fn healthy(&self, now: u64) -> bool {
        let failed_at = self.failed_at.load(Relaxed);
        failed_at == 0 || now.saturating_sub(failed_at) >= COOLDOWN_MS
    }

    fn failed(&self, error: &io::Error) {
        if self.failed_at.swap(now_ms().max(1), Relaxed) == 0 {
            warn!("upstream {} failed: {error}", self.addr);
        } else {
            debug!("upstream {} failed: {error}", self.addr);
        }
    }

    fn succeeded(&self) {
        if self.failed_at.load(Relaxed) != 0 && self.failed_at.swap(0, Relaxed) != 0 {
            info!("upstream {} recovered", self.addr);
        }
    }

    fn spoof(&self, client: SocketAddr, mark: Option<u32>) -> Option<Spoof> {
        self.transparent.then_some(Spoof { client, mark })
    }
}

async fn accept(listener: TcpListener, current: Arc<Current>) {
    loop {
        let (stream, peer) = net::accept(&listener).await;
        let agent = crate::snapshot(&current);
        tokio::spawn(async move {
            if let Err(e) = tcp_session(&agent, stream).await {
                debug!("tunnel connection from {peer}: {e}");
            }
        });
    }
}

fn invalid(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, what)
}

async fn read_header(stream: &TcpStream) -> io::Result<Header> {
    let mut buf = [0; proto::MAX_LEN];
    net::read_exact(stream, &mut buf[..PREFIX_LEN]).await?;
    let len = Header::len_from_prefix(&buf).ok_or_else(|| invalid("bad tunnel header"))?;
    net::read_exact(stream, &mut buf[PREFIX_LEN..len]).await?;
    Header::read(&buf)
        .map(|(header, _)| header)
        .ok_or_else(|| invalid("bad tunnel header"))
}

async fn tcp_session(agent: &Agent, inbound: TcpStream) -> io::Result<()> {
    let header = timeout(PREFACE_TIMEOUT, read_header(&inbound)).await??;
    let service = agent
        .tcp
        .get(&header.service)
        .ok_or_else(|| invalid("unknown service"))?;
    let mut early = Vec::new();
    let (pool, login) = match &service.routes {
        Routes::Fixed(pool) => (pool, None),
        Routes::ByHost(hosts) => {
            let handshake = minecraft::read_handshake(&inbound, &mut early).await?;
            // "*" catches everything else, such as players connecting by IP address.
            let Some(pool) = hosts.get(&handshake.host).or_else(|| hosts.get("*")) else {
                info!(
                    "{}: {}: unknown host {:?}",
                    service.id, header.client, handshake.host
                );
                return minecraft::reject(
                    &inbound,
                    early,
                    handshake.login,
                    "Unknown server address",
                )
                .await;
            };
            (pool, Some(handshake.login))
        }
    };

    let Some((upstream, outbound)) = connect(pool, &header, agent.mark).await else {
        warn!("{}: {}: no upstream available", service.id, header.client);
        if let Some(login) = login {
            return minecraft::reject(&inbound, early, login, "Server unavailable").await;
        }
        return Ok(());
    };
    let stats = Tracked::new(&service.stats);
    let first = match upstream.proxy {
        Some(version) => {
            let mut first =
                proxy_protocol::header(version, header.client, header.local, Transport::Tcp);
            first.extend_from_slice(&early);
            first
        }
        None => early,
    };
    net::write_all(&outbound, &first).await?;

    let started = Instant::now();
    let traffic = [&stats.traffic[0].0, &stats.traffic[1].0];
    let (up, down) = splice::bidirectional(&inbound, &outbound, Some(traffic)).await?;
    info!(
        "{}: {} -> {} closed after {:.1?}, {up} B up, {down} B down",
        service.id,
        header.client,
        upstream.addr,
        started.elapsed()
    );
    Ok(())
}

async fn connect(
    pool: &Pool,
    header: &Header,
    mark: Option<u32>,
) -> Option<(Arc<Upstream>, TcpStream)> {
    for upstream in pool.candidates(header.client) {
        let attempt = net::tcp_upstream(upstream.addr, upstream.spoof(header.client, mark));
        match timeout(CONNECT_TIMEOUT, attempt).await {
            Ok(Ok(stream)) => {
                upstream.succeeded();
                return Some((upstream.clone(), stream));
            }
            Ok(Err(e)) => upstream.failed(&e),
            Err(_) => upstream.failed(&io::ErrorKind::TimedOut.into()),
        }
    }
    None
}

type FlowKey = (SocketAddr, Header);

struct Flow {
    socket: UdpSocket,
    edge: SocketAddr,
    /// PROXY protocol v2 header prepended to every datagram, if requested.
    prefix: Vec<u8>,
    upstream: Arc<Upstream>,
    /// Header sent back in front of replies.
    echo: [u8; proto::MAX_LEN],
    echo_len: usize,
    last_reply: AtomicU64,
    dead: AtomicBool,
    stats: Tracked,
}

/// Shared by both UDP threads. Slot indices are the epoll tokens of upstream sockets.
struct Shared {
    epoll: Epoll,
    slots: Mutex<Vec<Option<Arc<Flow>>>>,
}

impl Shared {
    fn slots(&self) -> MutexGuard<'_, Vec<Option<Arc<Flow>>>> {
        self.slots.lock().unwrap_or_else(PoisonError::into_inner)
    }
}

/// What the forwarding thread keeps per flow.
struct Entry {
    slot: usize,
    flow: Arc<Flow>,
    /// When the client last sent something.
    last_seen: u64,
}

/// Owned by the forwarding thread.
#[derive(Default)]
struct Flows {
    by_key: HashMap<FlowKey, Entry>,
    free: Vec<usize>,
}

impl Flows {
    fn lookup(
        &mut self,
        agent: &Agent,
        shared: &Shared,
        key: FlowKey,
        now: u64,
    ) -> Option<Arc<Flow>> {
        match self.by_key.get_mut(&key) {
            Some(entry) if !entry.flow.dead.load(Relaxed) => {
                entry.last_seen = now;
                return Some(entry.flow.clone());
            }
            Some(_) => {
                if let Some(entry) = self.by_key.remove(&key) {
                    release(&mut self.free, shared, &entry);
                }
            }
            None => {}
        }
        let flow = Arc::new(open_flow(agent, key, now)?);
        if self.by_key.len() >= agent.udp_max_flows {
            self.evict(shared);
        }
        let slot = {
            let mut slots = shared.slots();
            let slot = self.free.pop().unwrap_or(slots.len());
            if slot == slots.len() {
                slots.push(None);
            }
            slots[slot] = Some(flow.clone());
            slot
        };
        if let Err(e) = shared.epoll.add(flow.socket.as_raw_fd(), slot as u64) {
            warn!("udp flow from {}: {e}", key.1.client);
            shared.slots()[slot] = None;
            self.free.push(slot);
            return None;
        }
        let entry = Entry {
            slot,
            flow: flow.clone(),
            last_seen: now,
        };
        self.by_key.insert(key, entry);
        Some(flow)
    }

    fn sweep(&mut self, timeout_ms: u64, shared: &Shared) {
        let now = now_ms();
        let free = &mut self.free;
        self.by_key.retain(|(_, header), entry| {
            let last = entry.last_seen.max(entry.flow.last_reply.load(Relaxed));
            let keep = !entry.flow.dead.load(Relaxed) && now.saturating_sub(last) < timeout_ms;
            if !keep {
                debug!("udp flow from {} closed", header.client);
                release(free, shared, entry);
            }
            keep
        });
    }

    /// Closes the half of the flows whose clients have been quiet the longest. Players
    /// send all the time, so a flood of new sources only ever evicts itself.
    fn evict(&mut self, shared: &Shared) {
        let mut seen: Vec<u64> = self.by_key.values().map(|entry| entry.last_seen).collect();
        let count = (seen.len() / 2).max(1);
        let threshold = *seen.select_nth_unstable(count - 1).1;
        let free = &mut self.free;
        self.by_key.retain(|_, entry| {
            let keep = entry.last_seen > threshold;
            if !keep {
                entry.flow.stats.evicted.fetch_add(1, Relaxed);
                release(free, shared, entry);
            }
            keep
        });
    }
}

/// Frees the slot of a flow taken out of [`Flows::by_key`]. Its socket closes once
/// the other thread drops its clone.
fn release(free: &mut Vec<usize>, shared: &Shared, entry: &Entry) {
    shared.epoll.delete(entry.flow.socket.as_raw_fd());
    shared.slots()[entry.slot] = None;
    free.push(entry.slot);
}

/// Consecutive records of one flow, sent with one `sendmmsg`.
struct Run {
    key: FlowKey,
    flow: Option<Arc<Flow>>,
    bytes: u64,
}

impl Run {
    /// A pending ICMP error of a vanished upstream is reported to whichever call comes
    /// first, sending or receiving; either way, the client's next datagram opens a
    /// flow to another upstream.
    fn send(self, out: &mut SendBatch<'_>) {
        let Some(flow) = self.flow else {
            return;
        };
        flow.stats.traffic[0].0.fetch_add(self.bytes, Relaxed);
        if let Some(e) = out.flush(flow.socket.as_raw_fd(), &flow.prefix)
            && matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::NetworkUnreachable
            )
        {
            flow.upstream.failed(&e);
            flow.dead.store(true, Relaxed);
        }
    }
}

/// Forwards tunnelled datagrams to upstreams and expires idle flows.
fn edges_to_upstreams(current: &Current, tunnel: &UdpSocket, shared: &Shared) -> io::Result<()> {
    tunnel.set_read_timeout(Some(SWEEP_INTERVAL))?;
    let mut next_sweep = Instant::now() + SWEEP_INTERVAL;
    let mut flows = Flows::default();
    let mut batch = RecvBatch::new();
    let mut sends = SendBuf::new();
    loop {
        match batch.recv(tunnel.as_raw_fd(), true) {
            Ok(n) => {
                let agent = crate::snapshot(current);
                let now = now_ms();
                let mut out = sends.batch();
                let mut run: Option<Run> = None;
                for i in 0..n {
                    let Some(edge) = batch.source(i) else {
                        continue;
                    };
                    for (header, payload) in proto::records(batch.datagram(i)) {
                        let key = (edge, header);
                        if run.as_ref().is_none_or(|run| run.key != key) || out.is_full() {
                            if let Some(run) = run.take() {
                                run.send(&mut out);
                            }
                            let flow = flows.lookup(&agent, shared, key, now);
                            run = Some(Run {
                                key,
                                flow,
                                bytes: 0,
                            });
                        }
                        if let Some(run) = &mut run
                            && run.flow.is_some()
                        {
                            out.push(payload, None);
                            run.bytes += payload.len() as u64;
                        }
                    }
                }
                if let Some(run) = run {
                    run.send(&mut out);
                }
            }
            // The read timeout fired.
            Err(e)
                if matches!(
                    e.kind(),
                    io::ErrorKind::WouldBlock | io::ErrorKind::Interrupted
                ) => {}
            Err(e) => warn!("tunnel receive: {e}"),
        }
        if Instant::now() >= next_sweep {
            flows.sweep(crate::snapshot(current).udp_timeout_ms, shared);
            next_sweep = Instant::now() + SWEEP_INTERVAL;
        }
    }
}

/// Packs upstream replies for the edge, each prefixed with its flow's header.
fn upstreams_to_edges(tunnel: &UdpSocket, shared: &Shared) -> io::Result<()> {
    let mut batch = RecvBatch::new();
    let mut packer = Packer::new(tunnel.local_addr()?.is_ipv6());
    loop {
        // Read once per wakeup, after the wait.
        let mut now = None;
        shared.epoll.drain(|slot| {
            // A flow removed in the meantime is skipped; its socket closes once the
            // last clone is dropped.
            let Some(flow) = shared.slots().get(slot as usize).cloned().flatten() else {
                return;
            };
            match batch.recv(flow.socket.as_raw_fd(), false) {
                Ok(n) => {
                    let echo = &flow.echo[..flow.echo_len];
                    let mut bytes = 0;
                    for i in 0..n {
                        let datagram = batch.datagram(i);
                        packer.push(tunnel.as_raw_fd(), flow.edge, echo, datagram);
                        bytes += datagram.len() as u64;
                    }
                    flow.stats.traffic[1].0.fetch_add(bytes, Relaxed);
                    flow.last_reply
                        .store(*now.get_or_insert_with(now_ms), Relaxed);
                    flow.upstream.succeeded();
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => {
                    // Typically ECONNREFUSED: the next datagram from the client fails over.
                    flow.upstream.failed(&e);
                    flow.dead.store(true, Relaxed);
                    shared.epoll.delete(flow.socket.as_raw_fd());
                }
            }
        })?;
        packer.flush(tunnel.as_raw_fd());
    }
}

fn open_flow(agent: &Agent, (edge, header): FlowKey, now: u64) -> Option<Flow> {
    let Some(service) = agent.udp.get(&header.service) else {
        debug!("udp from {}: unknown service", header.client);
        return None;
    };
    for upstream in service.routes.candidates(header.client) {
        let socket =
            match net::udp_upstream(upstream.addr, upstream.spoof(header.client, agent.mark)) {
                Ok(socket) => socket,
                Err(e) => {
                    upstream.failed(&e);
                    continue;
                }
            };
        let prefix = match upstream.proxy {
            Some(version) => {
                proxy_protocol::header(version, header.client, header.local, Transport::Udp)
            }
            None => Vec::new(),
        };
        let mut echo = [0; proto::MAX_LEN];
        header.write(&mut echo[..header.len()]);
        debug!(
            "{}: udp flow {} -> {}",
            service.id, header.client, upstream.addr
        );
        return Some(Flow {
            socket,
            edge,
            prefix,
            upstream: upstream.clone(),
            echo,
            echo_len: header.len(),
            last_reply: AtomicU64::new(now),
            dead: AtomicBool::new(false),
            stats: Tracked::new(&service.stats),
        });
    }
    debug!("{}: {}: no upstream available", service.id, header.client);
    None
}
