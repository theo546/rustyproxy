//! Private side: terminates the tunnel and connects to the real servers.
//!
//! The configuration can be reloaded: connections and flows keep the upstream they
//! started with, new ones follow the new configuration.
//!
//! UDP runs on one worker per CPU. The tunnel steers each edge lane to one of them,
//! which owns its flows both ways: workers share nothing but the configuration, and
//! only as many work as edges have lanes.

use std::collections::HashMap;
use std::io;
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::num::NonZeroUsize;
use std::ops::{Deref, Range};
use std::os::fd::AsRawFd;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::config::{self, AgentService, ProxyVersion, Transport};
use crate::minecraft;
use crate::net::{self, PREFACE_TIMEOUT, Spoof};
use crate::proto::{self, Header, PREFIX_LEN};
use crate::udp::{BATCH, Epoll, Packer, RecvBatch, SendBatch, SendBuf};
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
    /// Bytes from and to clients.
    traffic: [AtomicU64; 2],
}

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
            &self.traffic[0],
            &self.traffic[1],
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
    udp_threads: Option<NonZeroUsize>,
    current: Arc<Current>,
}

pub fn start(config: &config::Agent) -> io::Result<Handle> {
    let current = Arc::new(Mutex::new(Arc::new(Agent::new(config, None)?)));
    let listener = net::tcp_listener(config.tunnel, true)?;
    tokio::spawn(accept(listener, current.clone()));
    // One per CPU this process may run on, unless configured.
    let workers = config
        .udp_threads
        .or_else(|| std::thread::available_parallelism().ok())
        .map_or(1, usize::from);
    let tunnels = net::udp_steered(config.tunnel, workers)?;
    for (index, tunnel) in tunnels.into_iter().enumerate() {
        let current = current.clone();
        crate::spawn_thread(&format!("udp-{index}"), move || {
            Worker::new(tunnel)?.run(&current)
        })?;
    }
    tokio::spawn(log_stats(current.clone()));
    info!("tunnel listening on {}", config.tunnel);
    Ok(Handle {
        tunnel: config.tunnel,
        udp_threads: config.udp_threads,
        current,
    })
}

impl Handle {
    pub fn reload(&self, config: &config::Agent) {
        if config.tunnel != self.tunnel {
            error!("reload: the tunnel address only changes on restart");
            return;
        }
        if config.udp_threads != self.udp_threads {
            warn!("reload: udp_threads only changes on restart");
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
    let traffic = Some(stats.traffic.each_ref());
    let (up, down) = splice::bidirectional(&inbound, &outbound, traffic).await?;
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
    /// The edge lane and header it comes with.
    key: FlowKey,
    socket: UdpSocket,
    /// PROXY protocol v2 header prepended to every datagram, if requested.
    prefix: Vec<u8>,
    upstream: Arc<Upstream>,
    /// Header sent back in front of replies.
    echo: [u8; proto::MAX_LEN],
    echo_len: usize,
    /// When the client last sent something, and when the upstream last replied.
    last_seen: u64,
    last_reply: u64,
    stats: Tracked,
}

/// A worker's flows. Slot indices are the epoll tokens of their upstream sockets,
/// which leave epoll as they close.
#[derive(Default)]
struct Flows {
    by_key: HashMap<FlowKey, usize>,
    slots: Vec<Option<Flow>>,
    free: Vec<usize>,
}

impl Flows {
    fn lookup(&mut self, agent: &Agent, epoll: &Epoll, key: FlowKey, now: u64) -> Option<usize> {
        if let Some(&slot) = self.by_key.get(&key) {
            if let Some(flow) = &mut self.slots[slot] {
                flow.last_seen = now;
            }
            return Some(slot);
        }
        let flow = open_flow(agent, key, now)?;
        // All workers together, this flow included: one worker may well hold them all.
        // Flows of a service a reload removed are left out until they close.
        let open: u64 = agent
            .udp
            .values()
            .map(|service| service.stats.active.load(Relaxed))
            .sum();
        if open > agent.udp_max_flows as u64 && !self.by_key.is_empty() {
            self.evict();
        }
        let slot = self.free.pop().unwrap_or(self.slots.len());
        if let Err(e) = epoll.add(flow.socket.as_raw_fd(), slot as u64) {
            warn!("udp flow from {}: {e}", key.1.client);
            if slot < self.slots.len() {
                self.free.push(slot);
            }
            return None;
        }
        if slot == self.slots.len() {
            self.slots.push(None);
        }
        self.slots[slot] = Some(flow);
        self.by_key.insert(key, slot);
        Some(slot)
    }

    fn close(&mut self, slot: usize) {
        if let Some(flow) = self.slots[slot].take() {
            self.by_key.remove(&flow.key);
            self.free.push(slot);
        }
    }

    fn sweep(&mut self, timeout_ms: u64) {
        let now = now_ms();
        let Self {
            by_key,
            slots,
            free,
        } = self;
        by_key.retain(|(_, header), slot| {
            let keep = slots[*slot].as_ref().is_some_and(|flow| {
                now.saturating_sub(flow.last_seen.max(flow.last_reply)) < timeout_ms
            });
            if !keep {
                debug!("udp flow from {} closed", header.client);
                slots[*slot] = None;
                free.push(*slot);
            }
            keep
        });
    }

    /// Closes the half of the flows whose clients have been quiet the longest. Players
    /// send all the time, so a flood of new sources only ever evicts itself.
    fn evict(&mut self) {
        let mut seen: Vec<u64> = self
            .slots
            .iter()
            .flatten()
            .map(|flow| flow.last_seen)
            .collect();
        let count = (seen.len() / 2).max(1);
        let threshold = *seen.select_nth_unstable(count - 1).1;
        let Self {
            by_key,
            slots,
            free,
        } = self;
        by_key.retain(|_, slot| {
            let keep = slots[*slot]
                .as_ref()
                .is_some_and(|flow| flow.last_seen > threshold);
            if !keep {
                if let Some(flow) = slots[*slot].take() {
                    flow.stats.evicted.fetch_add(1, Relaxed);
                }
                free.push(*slot);
            }
            keep
        });
    }
}

/// Consecutive records of one flow, sent with one `sendmmsg`.
struct Run {
    key: FlowKey,
    slot: Option<usize>,
    bytes: u64,
}

impl Run {
    /// A pending ICMP error of a vanished upstream is reported to whichever call comes
    /// first, sending or receiving; either way, the client's next datagram opens a
    /// flow to another upstream.
    fn send(self, out: &mut SendBatch<'_>, flows: &mut Flows) {
        let Some(slot) = self.slot else {
            return;
        };
        let Some(flow) = &flows.slots[slot] else {
            return;
        };
        flow.stats.traffic[0].fetch_add(self.bytes, Relaxed);
        if let Some(e) = out.flush(flow.socket.as_raw_fd(), &flow.prefix)
            && matches!(
                e.kind(),
                io::ErrorKind::ConnectionRefused
                    | io::ErrorKind::HostUnreachable
                    | io::ErrorKind::NetworkUnreachable
            )
        {
            flow.upstream.failed(&e);
            flows.close(slot);
        }
    }
}

/// Epoll token of a worker's tunnel socket; flows have their slot.
const TUNNEL: u64 = u64::MAX;

/// One UDP thread: the edge lanes the tunnel steers to it, and their flows.
struct Worker {
    tunnel: UdpSocket,
    flows: Flows,
    batch: RecvBatch,
    sends: SendBuf,
    packer: Packer,
    /// The records of a batch from the edges, with their datagram and the range of
    /// their payload.
    records: Vec<(FlowKey, usize, Range<usize>)>,
}

impl Worker {
    fn new(tunnel: UdpSocket) -> io::Result<Self> {
        Ok(Self {
            packer: Packer::new(tunnel.local_addr()?.is_ipv6()),
            tunnel,
            flows: Flows::default(),
            batch: RecvBatch::new(),
            sends: SendBuf::new(),
            records: Vec::new(),
        })
    }

    /// Forwards both ways, and expires idle flows.
    fn run(mut self, current: &Current) -> io::Result<()> {
        let epoll = Epoll::new()?;
        epoll.add(self.tunnel.as_raw_fd(), TUNNEL)?;
        let mut next_sweep = Instant::now() + SWEEP_INTERVAL;
        loop {
            let mut agent = None;
            epoll.drain(Some(SWEEP_INTERVAL), |token| {
                let agent = agent.get_or_insert_with(|| crate::snapshot(current));
                if token == TUNNEL {
                    // Replies packed so far leave first: forwarding a batch from the
                    // edges takes a send per flow.
                    self.packer.flush(self.tunnel.as_raw_fd());
                    self.on_edges(agent, &epoll);
                } else {
                    self.on_upstream(token as usize);
                }
            })?;
            self.packer.flush(self.tunnel.as_raw_fd());
            if Instant::now() >= next_sweep {
                self.flows.sweep(crate::snapshot(current).udp_timeout_ms);
                next_sweep = Instant::now() + SWEEP_INTERVAL;
            }
        }
    }

    fn on_edges(&mut self, agent: &Agent, epoll: &Epoll) {
        let n = match self.batch.recv(self.tunnel.as_raw_fd()) {
            Ok(n) => n,
            Err(e) => {
                if e.kind() != io::ErrorKind::WouldBlock {
                    warn!("tunnel receive: {e}");
                }
                return;
            }
        };
        let now = now_ms();
        self.records.clear();
        for i in 0..n {
            let Some(edge) = self.batch.source(i) else {
                continue;
            };
            let data = self.batch.data(i);
            for (header, payload) in self.batch.datagrams(i).flat_map(proto::records) {
                let start = payload.as_ptr().addr() - data.as_ptr().addr();
                self.records
                    .push(((edge, header), i, start..start + payload.len()));
            }
        }
        // Edges mix the datagrams of all their clients: grouped by flow, each goes
        // upstream with as few `sendmmsg` as possible, still in the order received.
        self.records
            .sort_unstable_by_key(|(key, i, range)| (*key, *i, range.start));
        let mut out = self.sends.batch();
        let mut run: Option<Run> = None;
        for &(key, i, ref range) in &self.records {
            if run.as_ref().is_none_or(|run| run.key != key) || out.is_full() {
                if let Some(run) = run.take() {
                    run.send(&mut out, &mut self.flows);
                }
                let slot = self.flows.lookup(agent, epoll, key, now);
                run = Some(Run {
                    key,
                    slot,
                    bytes: 0,
                });
            }
            if let Some(run) = &mut run
                && run.slot.is_some()
            {
                let payload = &self.batch.data(i)[range.clone()];
                out.push(payload, None);
                run.bytes += payload.len() as u64;
            }
        }
        if let Some(run) = run {
            run.send(&mut out, &mut self.flows);
        }
    }

    /// Packs an upstream's replies for the edge, each prefixed with its flow's header,
    /// until none are left: the requests they answer were already paid for, and
    /// replies left waiting overflow while the thread forwards ever more requests.
    fn on_upstream(&mut self, slot: usize) {
        // A flow closed in the meantime took its socket, and its events, with it.
        let Some(Some(flow)) = self.flows.slots.get_mut(slot) else {
            return;
        };
        loop {
            match self.batch.recv(flow.socket.as_raw_fd()) {
                Ok(n) => {
                    let echo = &flow.echo[..flow.echo_len];
                    let mut bytes = 0;
                    for datagram in (0..n).flat_map(|i| self.batch.datagrams(i)) {
                        self.packer
                            .push(self.tunnel.as_raw_fd(), flow.key.0, echo, datagram);
                        bytes += datagram.len() as u64;
                    }
                    flow.stats.traffic[1].fetch_add(bytes, Relaxed);
                    flow.last_reply = now_ms();
                    flow.upstream.succeeded();
                    if n < BATCH {
                        return;
                    }
                }
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => return,
                Err(e) => {
                    // Typically ECONNREFUSED: the next datagram from the client fails over.
                    flow.upstream.failed(&e);
                    self.flows.close(slot);
                    return;
                }
            }
        }
    }
}

fn open_flow(agent: &Agent, key: FlowKey, now: u64) -> Option<Flow> {
    let header = key.1;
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
            key,
            socket,
            prefix,
            upstream: upstream.clone(),
            echo,
            echo_len: header.len(),
            last_seen: now,
            last_reply: now,
            stats: Tracked::new(&service.stats),
        });
    }
    debug!("{}: {}: no upstream available", service.id, header.client);
    None
}
