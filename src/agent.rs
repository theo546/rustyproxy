//! Private side: terminates the tunnel and connects to the real servers.
//!
//! The configuration can be reloaded: connections and flows keep the upstream they
//! started with, new ones follow the new configuration.
//!
//! Each tunnel has its own address and services: what reaches it, with any client
//! address, only reaches those.
//!
//! UDP runs on one worker per CPU, with a socket of each tunnel. A tunnel steers each
//! edge lane to one of them, which owns the lane's flows both ways until it is too
//! busy: it then gives flows away, sockets and all, to the other workers, hands them
//! the flows' records, and packs their replies with the lane's others.

use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::hash::{Hash, Hasher};
use std::io;
use std::mem::{swap, take};
use std::net::{SocketAddr, ToSocketAddrs, UdpSocket};
use std::num::NonZeroUsize;
use std::ops::{Deref, Range};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering::Relaxed};
use std::sync::{Arc, LazyLock, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::time::timeout;

use crate::config::{self, AgentService, ProxyVersion, Transport};
use crate::minecraft;
use crate::net::{self, PREFACE_TIMEOUT, Spoof};
use crate::proto::{self, Header, PREFIX_LEN};
use crate::udp::{BATCH, Epoll, Packer, RecvBatch, SendBatch, SendBuf};
use crate::uring::{Ring, Sends};
use crate::{proxy_protocol, splice};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a failed upstream is tried only after the healthy ones.
const COOLDOWN_MS: u64 = 10_000;
const SWEEP_INTERVAL: Duration = Duration::from_secs(1);
/// How often a UDP worker checks how busy it was.
const SHED_INTERVAL: Duration = Duration::from_millis(100);
/// Entries of a worker's io_uring: a batch of sends from the edges can fill it.
const RING_ENTRIES: u32 = 1024;
/// Datagrams both ways since the last check, beyond which a flow is busy: it is
/// read with `recvmmsg`, which takes all it has at once.
const BUSY_FLOW: u32 = 64;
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
    /// The tunnels it is reached through, by index.
    tunnels: Vec<usize>,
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
    /// Tunnel addresses, whose index tells tunnels apart.
    tunnels: Vec<SocketAddr>,
    udp_threads: Option<NonZeroUsize>,
    udp_io_uring: bool,
    current: Arc<Current>,
}

pub fn start(config: &config::Agent) -> io::Result<Handle> {
    let tunnels: Vec<_> = (config.tunnels.values()).map(|t| t.address).collect();
    let current = Arc::new(Mutex::new(Arc::new(Agent::new(config, &tunnels, None)?)));
    for (index, &address) in tunnels.iter().enumerate() {
        let listener = net::tcp_listener(address, true)?;
        tokio::spawn(accept(listener, index, current.clone()));
    }
    // One per CPU this process may run on, unless configured.
    let workers = config
        .udp_threads
        .or_else(|| std::thread::available_parallelism().ok())
        .map_or(1, usize::from);
    let mut groups = (tunnels.iter())
        .map(|&address| net::udp_steered(address, workers).map(Vec::into_iter))
        .collect::<io::Result<Vec<_>>>()?;
    let mailboxes: Arc<[Mailbox]> = (0..workers)
        .map(|_| Mailbox::new())
        .collect::<io::Result<_>>()?;
    // Not everywhere: Docker's default seccomp profile, for one, forbids io_uring.
    let rings = config
        .udp_io_uring
        .then(|| (0..workers).map(|_| Ring::new(RING_ENTRIES)).collect());
    let (mut rings, no_ring) = match rings {
        Some(Ok(rings)) => (rings, None),
        Some(Err(e)) => (Vec::new(), Some(e)),
        None => (Vec::new(), None),
    };
    for index in 0..workers {
        // Its socket of each tunnel.
        let sockets = groups.iter_mut().filter_map(Iterator::next).collect();
        let (current, mailboxes, ring) = (current.clone(), mailboxes.clone(), rings.pop());
        crate::spawn_thread(&format!("udp-{index}"), move || {
            Worker::new(index, sockets, mailboxes, ring)?.run(&current)
        })?;
    }
    tokio::spawn(log_stats(current.clone()));
    for (name, tunnel) in &config.tunnels {
        info!("tunnel {name} listening on {}", tunnel.address);
    }
    if let Some(e) = no_ring {
        info!("udp: no io_uring ({e}), one system call per upstream socket");
    } else if config.udp_io_uring {
        debug!("udp: io_uring in use");
    }
    Ok(Handle {
        tunnels,
        udp_threads: config.udp_threads,
        udp_io_uring: config.udp_io_uring,
        current,
    })
}

impl Handle {
    pub fn reload(&self, config: &config::Agent) {
        // Addresses are unique on both sides.
        if config.tunnels.len() != self.tunnels.len()
            || (config.tunnels.values()).any(|tunnel| !self.tunnels.contains(&tunnel.address))
        {
            error!("reload: tunnel addresses only change on restart");
            return;
        }
        if config.udp_threads != self.udp_threads {
            warn!("reload: udp_threads only changes on restart");
        }
        if config.udp_io_uring != self.udp_io_uring {
            warn!("reload: udp_io_uring only changes on restart");
        }
        match Agent::new(config, &self.tunnels, Some(&crate::snapshot(&self.current))) {
            Ok(agent) => {
                *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(agent);
                info!("configuration reloaded");
            }
            Err(e) => error!("reload: {e}"),
        }
    }
}

impl Agent {
    /// `addresses` gives the index of each tunnel.
    fn new(
        config: &config::Agent,
        addresses: &[SocketAddr],
        previous: Option<&Self>,
    ) -> io::Result<Self> {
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
            let tunnels = (config.tunnels.values())
                .filter(|tunnel| tunnel.services.contains(&id))
                .filter_map(|tunnel| addresses.iter().position(|&a| a == tunnel.address))
                .collect();
            match service {
                AgentService::Tcp { upstreams, .. } => {
                    let routes = Routes::Fixed(Pool::new(upstreams)?);
                    let service = Service::new(id, routes, tunnels, previous.map(|a| &a.tcp));
                    agent.tcp.insert(key, service);
                }
                AgentService::Udp { upstreams, .. } => {
                    let routes = Pool::new(upstreams)?;
                    let service = Service::new(id, routes, tunnels, previous.map(|a| &a.udp));
                    agent.udp.insert(key, service);
                }
                AgentService::Minecraft { hosts, .. } => {
                    let mut by_host = HashMap::new();
                    for (host, upstreams) in hosts {
                        by_host.insert(minecraft::normalize_host(host), Pool::new(upstreams)?);
                    }
                    let routes = Routes::ByHost(by_host);
                    let service = Service::new(id, routes, tunnels, previous.map(|a| &a.tcp));
                    agent.tcp.insert(key, service);
                }
            }
        }
        for service in &config.services {
            let (id, protocol) = (service.id(), service.protocol());
            let tunnels: Vec<_> = (config.tunnels.iter())
                .filter(|(_, tunnel)| tunnel.services.iter().any(|other| other == id))
                .map(|(name, _)| name.as_str())
                .collect();
            info!("{id}: {protocol} service ready on {}", tunnels.join(", "));
        }
        Ok(agent)
    }
}

impl<R> Service<R> {
    /// Keeps the stats of the service it replaces among `previous`, if any.
    fn new(
        id: String,
        routes: R,
        tunnels: Vec<usize>,
        previous: Option<&HashMap<u32, Self>>,
    ) -> Self {
        let stats = (previous.and_then(|services| services.get(&proto::service_key(&id))))
            .map_or_else(Arc::default, |service| service.stats.clone());
        Self {
            id,
            routes,
            tunnels,
            stats,
        }
    }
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

/// Takes connections to the tunnel of index `tunnel`.
async fn accept(listener: TcpListener, tunnel: usize, current: Arc<Current>) {
    loop {
        let (stream, peer) = net::accept(&listener).await;
        let agent = crate::snapshot(&current);
        tokio::spawn(async move {
            if let Err(e) = tcp_session(&agent, tunnel, stream).await {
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

async fn tcp_session(agent: &Agent, tunnel: usize, inbound: TcpStream) -> io::Result<()> {
    let header = timeout(PREFACE_TIMEOUT, read_header(&inbound)).await??;
    let service = agent
        .tcp
        .get(&header.service)
        .ok_or_else(|| invalid("unknown service"))?;
    if !service.tunnels.contains(&tunnel) {
        return Err(invalid(&format!("{}: not on this tunnel", service.id)));
    }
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

/// A flow, by the edge lane it comes through and its header.
#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(test, derive(Debug))]
struct FlowKey {
    /// The lane's address.
    edge: SocketAddr,
    header: Header,
    /// Index of the lane's tunnel. Last, which comparisons seldom reach, and a u32
    /// rather than a usize, as sorting moves records whole.
    tunnel: u32,
}

/// Leaves the tunnel out, saving a round of SipHash per lookup: flows apart by tunnel
/// alone, of an edge reaching two tunnels from one address, share a hash.
impl Hash for FlowKey {
    fn hash<H: Hasher>(&self, state: &mut H) {
        self.edge.hash(state);
        self.header.hash(state);
    }
}

struct Flow {
    /// The edge lane and header it comes with.
    key: FlowKey,
    /// The worker the tunnel steers that lane to, which packs the lane's replies and,
    /// once it gave the flow away, hands over its records.
    home: usize,
    /// Number of the last of those records sent upstream.
    seq: u64,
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
    /// Datagrams both ways since the worker last checked how busy it was.
    recent: u32,
    stats: Tracked,
}

/// A worker's flows. Slot indices are the epoll tokens of their upstream sockets,
/// which leave epoll as they close.
struct Flows {
    /// The worker they belong to.
    index: usize,
    by_key: HashMap<FlowKey, usize>,
    slots: Vec<Option<Flow>>,
    free: Vec<usize>,
    /// Flows of other workers' lanes gone since last handed over: their home, key
    /// and last record.
    closed: Vec<(usize, FlowKey, u64)>,
    /// Past `udp_max_flows`, for flows to be evicted once the sends in flight
    /// complete: their sockets must stay open until then.
    full: bool,
}

impl Flows {
    fn new(index: usize) -> Self {
        Self {
            index,
            by_key: HashMap::new(),
            slots: Vec::new(),
            free: Vec::new(),
            closed: Vec::new(),
            full: false,
        }
    }

    fn lookup(
        &mut self,
        agent: &Agent,
        epoll: &Epoll,
        key: FlowKey,
        home: usize,
        now: u64,
    ) -> Option<usize> {
        if let Some(&slot) = self.by_key.get(&key) {
            if let Some(flow) = &mut self.slots[slot] {
                flow.last_seen = now;
            }
            return Some(slot);
        }
        let flow = open_flow(agent, key, home, now)?;
        // All workers together, this flow included: one worker may well hold them all.
        // Flows of a service a reload removed are left out until they close.
        let open: u64 = agent
            .udp
            .values()
            .map(|service| service.stats.active.load(Relaxed))
            .sum();
        self.full |= open > agent.udp_max_flows as u64 && !self.by_key.is_empty();
        self.insert(epoll, flow)
    }

    fn insert(&mut self, epoll: &Epoll, flow: Flow) -> Option<usize> {
        let slot = self.free.pop().unwrap_or(self.slots.len());
        if let Err(e) = epoll.add(flow.socket.as_raw_fd(), slot as u64) {
            warn!("udp flow from {}: {e}", flow.key.header.client);
            if slot < self.slots.len() {
                self.free.push(slot);
            }
            return None;
        }
        if slot == self.slots.len() {
            self.slots.push(None);
        }
        // Records of a flow given away all follow it, until it closed wherever it is:
        // a flow taken over cannot be open here already.
        debug_assert!(!self.by_key.contains_key(&flow.key));
        self.by_key.insert(flow.key, slot);
        self.slots[slot] = Some(flow);
        Some(slot)
    }

    /// Takes over a flow another worker gave away.
    fn adopt(&mut self, epoll: &Epoll, flow: Flow) {
        let (home, key, seq) = (flow.home, flow.key, flow.seq);
        if self.insert(epoll, flow).is_none() {
            self.gone(home, key, seq);
        }
    }

    /// Sends `records`, whose payloads are in `data`, to their flows' upstreams. Flows
    /// opened for them have worker `home` as theirs.
    fn forward(
        &mut self,
        agent: &Agent,
        epoll: &Epoll,
        io: &mut Io,
        home: usize,
        records: &mut [(FlowKey, u64, Range<usize>)],
        data: &[u8],
    ) {
        let now = now_ms();
        // Edges mix the datagrams of all their clients: grouped by flow, each goes
        // upstream with as few system calls as possible, still in the order received.
        // Compared in place: copying keys out for each comparison took 40 % longer.
        records.sort_unstable_by(|(a, _, x), (b, _, y)| a.cmp(b).then(x.start.cmp(&y.start)));
        let mut out = io.sends.batch();
        let mut singles = io.ring.as_mut().map(Ring::sends);
        let mut run: Option<Run> = None;
        for (key, seq, range) in &*records {
            if run.as_ref().is_none_or(|run| run.key != *key) || out.is_full() {
                if let Some(run) = run.take() {
                    run.send(&mut out, singles.as_mut(), self);
                }
                let slot = self.lookup(agent, epoll, *key, home, now);
                run = Some(Run {
                    key: *key,
                    home,
                    seq: *seq,
                    slot,
                    first: None,
                    count: 0,
                    bytes: 0,
                });
            }
            if let Some(run) = &mut run {
                run.seq = *seq;
                if run.slot.is_some() {
                    run.push(&mut out, &data[range.clone()]);
                }
            }
        }
        if let Some(run) = run {
            run.send(&mut out, singles.as_mut(), self);
        }
        if let Some(singles) = singles {
            singles.finish(|slot, e| {
                if refused(&e)
                    && let Some(Some(flow)) = self.slots.get(slot as usize)
                {
                    flow.upstream.failed(&e);
                    self.close(slot as usize);
                }
            });
        }
        if self.full {
            self.full = false;
            self.evict();
        }
    }

    /// Removes a flow, to close it or give it away.
    fn take(&mut self, slot: usize) -> Option<Flow> {
        let flow = self.slots[slot].take()?;
        self.by_key.remove(&flow.key);
        self.free.push(slot);
        Some(flow)
    }

    fn close(&mut self, slot: usize) {
        if let Some(flow) = self.take(slot) {
            self.gone(flow.home, flow.key, flow.seq);
        }
    }

    /// Tells the flow's home, if another worker, that it is gone after record `seq`.
    fn gone(&mut self, home: usize, key: FlowKey, seq: u64) {
        if home != self.index {
            self.closed.push((home, key, seq));
        }
    }

    /// Closes the flows `keep` turns down.
    fn retain(&mut self, mut keep: impl FnMut(&Flow) -> bool) {
        let Self {
            index,
            by_key,
            slots,
            free,
            closed,
            ..
        } = self;
        by_key.retain(|_, slot| {
            let Some(flow) = slots[*slot].take_if(|flow| !keep(flow)) else {
                return true;
            };
            if flow.home != *index {
                closed.push((flow.home, flow.key, flow.seq));
            }
            free.push(*slot);
            false
        });
    }

    fn sweep(&mut self, timeout_ms: u64) {
        let now = now_ms();
        self.retain(|flow| {
            let keep = now.saturating_sub(flow.last_seen.max(flow.last_reply)) < timeout_ms;
            if !keep {
                debug!("udp flow from {} closed", flow.key.header.client);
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
        self.retain(|flow| {
            let keep = flow.last_seen > threshold;
            if !keep {
                flow.stats.evicted.fetch_add(1, Relaxed);
            }
            keep
        });
    }
}

/// Consecutive records of one flow. Several go with one `sendmmsg`; a single one,
/// as players send, along with those of other flows through io_uring.
struct Run<'a> {
    key: FlowKey,
    home: usize,
    /// Number of the last record.
    seq: u64,
    slot: Option<usize>,
    /// The first payload, queued with the second.
    first: Option<&'a [u8]>,
    count: u32,
    bytes: u64,
}

impl<'a> Run<'a> {
    fn push(&mut self, out: &mut SendBatch<'a>, payload: &'a [u8]) {
        match self.first {
            None => self.first = Some(payload),
            Some(first) if self.count == 1 => out.push(first, None),
            Some(_) => {}
        }
        if self.count > 0 {
            out.push(payload, None);
        }
        self.count += 1;
        self.bytes += payload.len() as u64;
    }

    /// A pending ICMP error of a vanished upstream is reported to whichever call comes
    /// first, sending or receiving; either way, the client's next datagram opens a
    /// flow to another upstream.
    fn send(self, out: &mut SendBatch<'a>, singles: Option<&mut Sends<'a>>, flows: &mut Flows) {
        let Some(slot) = self.slot else {
            flows.gone(self.home, self.key, self.seq);
            return;
        };
        let Some(flow) = &mut flows.slots[slot] else {
            return;
        };
        flow.seq = self.seq;
        flow.recent += self.count;
        flow.stats.traffic[0].fetch_add(self.bytes, Relaxed);
        let fd = flow.socket.as_raw_fd();
        let error = match (self.first, singles) {
            (Some(payload), Some(singles)) if self.count == 1 => {
                singles.push(fd, &flow.prefix, payload, slot as u64);
                None
            }
            (Some(payload), None) if self.count == 1 => {
                out.push(payload, None);
                out.flush(fd, &flow.prefix)
            }
            _ => out.flush(fd, &flow.prefix),
        };
        if let Some(e) = error
            && refused(&e)
        {
            flow.upstream.failed(&e);
            flows.close(slot);
        }
    }
}

/// Whether a send failed for want of an upstream.
fn refused(error: &io::Error) -> bool {
    matches!(
        error.kind(),
        io::ErrorKind::ConnectionRefused
            | io::ErrorKind::HostUnreachable
            | io::ErrorKind::NetworkUnreachable
    )
}

/// The flows a worker gave away, and to whom: their later records follow them, each
/// numbered, until the new owner tells which was the last one before the flow closed.
#[derive(Default)]
struct Given(HashMap<FlowKey, (usize, u64)>);

impl Given {
    /// Where to hand over the records of `key`, if it was given away, and the number
    /// of the next one.
    fn next(&mut self, key: &FlowKey) -> Option<(usize, u64)> {
        // Most of the time, nothing was given away.
        if self.0.is_empty() {
            return None;
        }
        let (owner, seq) = self.0.get_mut(key)?;
        *seq += 1;
        Some((*owner, *seq))
    }

    fn add(&mut self, key: FlowKey, owner: usize) {
        self.0.insert(key, (owner, 0));
    }

    /// `owner` closed `key` after record `seq`: unless more followed, which open it
    /// again over there, later ones open it here.
    fn closed(&mut self, key: FlowKey, owner: usize, seq: u64) {
        if let Entry::Occupied(route) = self.0.entry(key)
            && *route.get() == (owner, seq)
        {
            route.remove();
        }
    }

    /// Records from `seq` on never reached the owner of `key`: numbering goes on
    /// from the last that did.
    fn dropped(&mut self, key: &FlowKey, seq: u64) {
        if let Some(route) = self.0.get_mut(key)
            && route.1 >= seq
        {
            route.1 = seq - 1;
        }
    }
}

/// What a worker hands another.
#[derive(Default)]
struct Parcel {
    /// The worker that handed it over.
    from: usize,
    /// Flows of the giver's lanes to take over, with nothing in flight.
    flows: Vec<Flow>,
    /// Records for flows of the giver's lanes, numbered per flow, with their payload
    /// in `data`.
    requests: Vec<(FlowKey, u64, Range<usize>)>,
    /// Replies for edge lanes of the receiver: the lane, by tunnel and address, and
    /// the length of the header the payload follows in `data`.
    replies: Vec<(u32, SocketAddr, usize, Range<usize>)>,
    data: Vec<u8>,
    /// Flows of the receiver's lanes gone, after which record.
    closed: Vec<(FlowKey, u64)>,
}

impl Parcel {
    fn request(&mut self, key: FlowKey, seq: u64, payload: &[u8]) {
        let start = self.data.len();
        self.data.extend_from_slice(payload);
        self.requests.push((key, seq, start..self.data.len()));
    }

    fn reply(&mut self, key: &FlowKey, header: &[u8], payload: &[u8]) {
        let start = self.data.len();
        self.data.extend_from_slice(header);
        self.data.extend_from_slice(payload);
        let range = start..self.data.len();
        (self.replies).push((key.tunnel, key.edge, header.len(), range));
    }

    /// What its records take: empty datagrams are records too.
    fn bytes(&self) -> usize {
        self.data.len()
            + self.requests.len() * size_of::<(FlowKey, u64, Range<usize>)>()
            + self.replies.len() * size_of::<(u32, SocketAddr, usize, Range<usize>)>()
    }

    /// Empty datagrams carry no data, but are records all the same.
    fn is_empty(&self) -> bool {
        self.flows.is_empty()
            && self.requests.is_empty()
            && self.replies.is_empty()
            && self.closed.is_empty()
    }

    fn clear(&mut self) {
        self.flows.clear();
        self.requests.clear();
        self.replies.clear();
        self.data.clear();
        self.closed.clear();
    }
}

/// Once a mailbox holds this much, its receiver is that far behind: records are
/// dropped, as a full socket buffer drops datagrams.
const MAILBOX_BYTES: usize = 4 << 20;
/// What a worker gathers for another at most before handing it over: the replies of
/// a flow read until none are left could otherwise pile up without end.
const PARCEL_BYTES: usize = 64 << 10;
/// Emptied parcels a mailbox keeps for senders to fill again. Each may have grown to
/// a parcel's worth: the others are freed.
const SPARE_PARCELS: usize = 16;

/// Where workers leave parcels for one of them, woken up through an eventfd.
struct Mailbox {
    queue: Mutex<Queue>,
    wake: OwnedFd,
    /// Share of its time the receiver lately spent working, out of [`FULL_LOAD`]. Busy
    /// more than three quarters of the time, it gives flows away.
    load: AtomicU32,
}

/// The load of a worker busy all the time.
const FULL_LOAD: u32 = 1_000_000;

#[derive(Default)]
struct Queue {
    parcels: Vec<Parcel>,
    bytes: usize,
    /// Parcels the receiver emptied, for senders to fill again.
    spare: Vec<Parcel>,
}

impl Mailbox {
    fn new() -> io::Result<Self> {
        // SAFETY: plain syscall; a non-negative result is a descriptor we own.
        let fd = unsafe { libc::eventfd(0, libc::EFD_CLOEXEC | libc::EFD_NONBLOCK) };
        if fd < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            queue: Mutex::default(),
            // SAFETY: `fd` was just created and is owned by nobody else.
            wake: unsafe { OwnedFd::from_raw_fd(fd) },
            load: AtomicU32::new(0),
        })
    }

    /// Leaves `parcel`, from worker `from`, which gets an empty one in exchange, and
    /// wakes the receiver up unless parcels were waiting already. Records that find
    /// the mailbox full stay behind in `parcel`; flows and notices always go.
    fn post(&self, from: usize, parcel: &mut Parcel) {
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let mut sent = queue.spare.pop().unwrap_or_default();
        if queue.bytes < MAILBOX_BYTES {
            swap(parcel, &mut sent);
        } else {
            swap(&mut parcel.flows, &mut sent.flows);
            swap(&mut parcel.closed, &mut sent.closed);
            if sent.is_empty() {
                queue.spare.push(sent);
                return;
            }
        }
        sent.from = from;
        queue.bytes += sent.bytes();
        let wake = queue.parcels.is_empty();
        queue.parcels.push(sent);
        drop(queue);
        if wake {
            let one = 1u64;
            // SAFETY: writes the 8 bytes of a live u64. It only fails once the counter
            // is full, when the receiver is woken up already.
            unsafe { libc::write(self.wake.as_raw_fd(), (&raw const one).cast(), 8) };
        }
    }

    /// Takes the parcels waiting into `inbox`, whose emptied ones go back to senders.
    fn collect(&self, inbox: &mut Vec<Parcel>) {
        inbox.truncate(SPARE_PARCELS);
        let mut count = 0u64;
        // First: a sender finding no parcels after this wakes the receiver again.
        // SAFETY: reads 8 bytes into a live u64.
        unsafe { libc::read(self.wake.as_raw_fd(), (&raw mut count).cast(), 8) };
        let mut queue = self.queue.lock().unwrap_or_else(PoisonError::into_inner);
        let Queue {
            parcels,
            bytes,
            spare,
        } = &mut *queue;
        spare.append(inbox);
        swap(parcels, inbox);
        *bytes = 0;
    }
}

/// Hands `parcel` over through `mailbox`. Records it had no room for are dropped: their
/// flows are numbered again from the last record handed over.
fn hand_over(mailbox: &Mailbox, from: usize, parcel: &mut Parcel, given: &mut Given) {
    mailbox.post(from, parcel);
    for (key, seq, _) in &parcel.requests {
        given.dropped(key, *seq);
    }
    parcel.clear();
}

/// What a worker uses its upstream sockets with.
struct Io {
    sends: SendBuf,
    /// When the kernel allows it.
    ring: Option<Ring>,
}

/// Epoll tokens of a worker's mailbox and of its first tunnel socket, the others
/// following; flows have their slot, far below.
const MAILBOX: u64 = 1 << 63;
const TUNNELS: u64 = MAILBOX + 1;

/// A worker's socket of one tunnel, and the replies packed for it: its edges only
/// take them from the tunnel's address.
struct Tunnel {
    socket: UdpSocket,
    packer: Packer,
}

/// One UDP thread: the edge lanes the tunnels steer to it, and their flows, but for
/// those it gave away; and the flows other workers gave it.
struct Worker {
    index: usize,
    /// By index.
    tunnels: Vec<Tunnel>,
    flows: Flows,
    batch: RecvBatch,
    io: Io,
    /// Flows whose sockets epoll found readable in its last round, and those of them
    /// read through io_uring, with their sockets.
    ready: Vec<usize>,
    through_ring: (Vec<usize>, Vec<RawFd>),
    /// The records of a batch from the edges for flows kept here, with the range of
    /// their payload in the batch.
    records: Vec<(FlowKey, u64, Range<usize>)>,
    given: Given,
    mailboxes: Arc<[Mailbox]>,
    /// What this worker has for each worker so far.
    outgoing: Vec<Parcel>,
    /// Parcels taken from the mailbox, emptied once handled.
    inbox: Vec<Parcel>,
}

impl Worker {
    fn new(
        index: usize,
        sockets: Vec<UdpSocket>,
        mailboxes: Arc<[Mailbox]>,
        ring: Option<Ring>,
    ) -> io::Result<Self> {
        let tunnels = (sockets.into_iter())
            .map(|socket| {
                let packer = Packer::new(socket.local_addr()?.is_ipv6());
                Ok(Tunnel { socket, packer })
            })
            .collect::<io::Result<_>>()?;
        Ok(Self {
            index,
            tunnels,
            flows: Flows::new(index),
            batch: RecvBatch::new(),
            io: Io {
                sends: SendBuf::new(),
                ring,
            },
            ready: Vec::new(),
            through_ring: (Vec::new(), Vec::new()),
            records: Vec::new(),
            given: Given::default(),
            outgoing: mailboxes.iter().map(|_| Parcel::default()).collect(),
            mailboxes,
            inbox: Vec::new(),
        })
    }

    /// Forwards both ways, expires idle flows, and gives flows away while too busy.
    fn run(mut self, current: &Current) -> io::Result<()> {
        let epoll = Epoll::new()?;
        for (index, tunnel) in self.tunnels.iter().enumerate() {
            epoll.add(tunnel.socket.as_raw_fd(), TUNNELS + index as u64)?;
        }
        epoll.add(self.mailboxes[self.index].wake.as_raw_fd(), MAILBOX)?;
        let mut next_sweep = Instant::now() + SWEEP_INTERVAL;
        // Time spent from the first event to the end of each loop, since `window` began:
        // a thread that keeps up waits for events most of the time.
        let (mut window, mut busy) = (Instant::now(), Duration::ZERO);
        loop {
            let (mut agent, mut woke) = (None, None);
            epoll.drain(Some(SWEEP_INTERVAL), |tokens| {
                woke.get_or_insert_with(Instant::now);
                let agent = agent.get_or_insert_with(|| crate::snapshot(current));
                for &token in tokens {
                    match token {
                        MAILBOX => self.on_mailbox(agent, &epoll),
                        TUNNELS.. => self.on_edges(agent, &epoll, (token - TUNNELS) as usize),
                        slot => self.ready.push(slot as usize),
                    }
                }
                self.on_upstreams();
            })?;
            let now = Instant::now();
            if now - window >= SHED_INTERVAL {
                let load = busy.as_micros() * u128::from(FULL_LOAD) / (now - window).as_micros();
                let load = load.min(u128::from(FULL_LOAD)) as u32;
                self.mailboxes[self.index].load.store(load, Relaxed);
                if load > FULL_LOAD * 3 / 4 {
                    self.shed(&epoll, load);
                }
                for flow in self.flows.slots.iter_mut().flatten() {
                    flow.recent = 0;
                }
                (window, busy) = (now, Duration::ZERO);
            }
            if now >= next_sweep {
                self.flows.sweep(crate::snapshot(current).udp_timeout_ms);
                next_sweep = now + SWEEP_INTERVAL;
            }
            self.post();
            self.flush();
            busy += woke.map_or(Duration::ZERO, |woke| woke.elapsed());
        }
    }

    /// Sends the replies packed so far.
    fn flush(&mut self) {
        for Tunnel { socket, packer } in &mut self.tunnels {
            packer.flush(socket.as_raw_fd());
        }
    }

    /// Takes a batch from the edges through the tunnel of index `tunnel`.
    fn on_edges(&mut self, agent: &Agent, epoll: &Epoll, tunnel: usize) {
        // Replies packed so far leave first: forwarding a batch from the edges takes a
        // send per flow.
        self.flush();
        let n = match self.batch.recv(self.tunnels[tunnel].socket.as_raw_fd()) {
            Ok(n) => n,
            Err(e) => {
                if e.kind() != io::ErrorKind::WouldBlock {
                    warn!("tunnel receive: {e}");
                }
                return;
            }
        };
        self.records.clear();
        let buffer = self.batch.buffer();
        for i in 0..n {
            let Some(edge) = self.batch.source(i) else {
                continue;
            };
            for (header, payload) in self.batch.datagrams(i).flat_map(proto::records) {
                let key = FlowKey {
                    edge,
                    header,
                    tunnel: tunnel as u32,
                };
                if let Some((owner, seq)) = self.given.next(&key) {
                    let parcel = &mut self.outgoing[owner];
                    parcel.request(key, seq, payload);
                    if parcel.bytes() >= PARCEL_BYTES {
                        hand_over(&self.mailboxes[owner], self.index, parcel, &mut self.given);
                    }
                } else {
                    let start = payload.as_ptr().addr() - buffer.as_ptr().addr();
                    self.records.push((key, 0, start..start + payload.len()));
                }
            }
        }
        // The new owners start on theirs meanwhile.
        self.post();
        let (records, data) = (&mut self.records, self.batch.buffer());
        self.flows
            .forward(agent, epoll, &mut self.io, self.index, records, data);
    }

    /// Packs the replies other workers handed over, takes over the flows they gave
    /// away, and sends upstream the records for those.
    fn on_mailbox(&mut self, agent: &Agent, epoll: &Epoll) {
        self.mailboxes[self.index].collect(&mut self.inbox);
        for parcel in &self.inbox {
            for &(tunnel, edge, header, ref range) in &parcel.replies {
                let (header, payload) = parcel.data[range.clone()].split_at(header);
                let Tunnel { socket, packer } = &mut self.tunnels[tunnel as usize];
                packer.push(socket.as_raw_fd(), edge, header, payload);
            }
        }
        // As for a batch from the edges.
        self.flush();
        for parcel in &mut self.inbox {
            for &(key, seq) in &parcel.closed {
                self.given.closed(key, parcel.from, seq);
            }
            for flow in parcel.flows.drain(..) {
                self.flows.adopt(epoll, flow);
            }
            let (records, data) = (&mut parcel.requests, &parcel.data);
            self.flows
                .forward(agent, epoll, &mut self.io, parcel.from, records, data);
            parcel.clear();
        }
    }

    /// Packs the replies of the flows found readable, each prefixed with its flow's
    /// header, until none are left: the requests they answer were already paid for,
    /// and replies left waiting overflow while the thread forwards ever more requests.
    /// Through io_uring, a datagram from each flow with a single system call, then
    /// another from those that had one: the flows that still had one are behind and,
    /// like busy flows and every flow without io_uring, are emptied with `recvmmsg`,
    /// which takes many at once.
    fn on_upstreams(&mut self) {
        let mut ready = take(&mut self.ready);
        if self.io.ring.is_some() {
            let (mut slots, mut fds) = take(&mut self.through_ring);
            slots.clear();
            fds.clear();
            ready.retain(|&slot| match self.flows.slots.get(slot) {
                Some(Some(flow)) if flow.recent <= BUSY_FLOW => {
                    slots.push(slot);
                    fds.push(flow.socket.as_raw_fd());
                    false
                }
                _ => true,
            });
            for _ in 0..2 {
                if let Some(ring) = &mut self.io.ring {
                    self.batch.recv_each(ring, &fds);
                }
                let mut kept = 0;
                for k in 0..slots.len() {
                    let result = self.batch.result(k);
                    if self.replied(slots[k], result.map(|_| k..k + 1)) {
                        (slots[kept], fds[kept]) = (slots[k], fds[k]);
                        kept += 1;
                    }
                }
                slots.truncate(kept);
                fds.truncate(kept);
            }
            ready.extend_from_slice(&slots);
            self.through_ring = (slots, fds);
        }
        for &slot in &ready {
            // A flow closed in the meantime took its socket, and its events, with it.
            while let Some(Some(flow)) = self.flows.slots.get(slot) {
                let n = self.batch.recv(flow.socket.as_raw_fd());
                let full = n.as_ref().is_ok_and(|&n| n == BATCH);
                if !self.replied(slot, n.map(|n| 0..n)) || !full {
                    break;
                }
            }
        }
        ready.clear();
        self.ready = ready;
    }

    /// Packs the replies of the flow in `slot` that the batch's `messages` hold, or
    /// closes it on an error other than a lack of them. Returns whether it got any.
    fn replied(&mut self, slot: usize, messages: io::Result<Range<usize>>) -> bool {
        let Some(Some(flow)) = self.flows.slots.get_mut(slot) else {
            return false;
        };
        let messages = match messages {
            Ok(messages) => messages,
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return false,
            Err(e) => {
                // Typically ECONNREFUSED: the next datagram from the client fails over.
                flow.upstream.failed(&e);
                self.flows.close(slot);
                return false;
            }
        };
        let echo = &flow.echo[..flow.echo_len];
        let Tunnel { socket, packer } = &mut self.tunnels[flow.key.tunnel as usize];
        let mut bytes = 0;
        for datagram in messages.flat_map(|i| self.batch.datagrams(i)) {
            if flow.home == self.index {
                packer.push(socket.as_raw_fd(), flow.key.edge, echo, datagram);
            } else {
                let parcel = &mut self.outgoing[flow.home];
                parcel.reply(&flow.key, echo, datagram);
                if parcel.bytes() >= PARCEL_BYTES {
                    let mailbox = &self.mailboxes[flow.home];
                    hand_over(mailbox, self.index, parcel, &mut self.given);
                }
            }
            flow.recent += 1;
            bytes += datagram.len() as u64;
        }
        flow.stats.traffic[1].fetch_add(bytes, Relaxed);
        flow.last_reply = now_ms();
        flow.upstream.succeeded();
        true
    }

    /// Gives flows of its own lanes away until its load would be back to half, each
    /// flow costing its share of the datagrams lately: the busiest first, each to the
    /// busiest worker that stays under half with it, so that as few as possible take
    /// part, as records handed over cost more than records forwarded here. A single
    /// lane's flows thus spread over as many workers as their load takes, but a flow
    /// too busy to fit anywhere stays. Replies still come back here, to be packed with
    /// the lane's others.
    fn shed(&mut self, epoll: &Epoll, mut load: u32) {
        let total: u64 = (self.flows.slots.iter().flatten())
            .map(|flow| u64::from(flow.recent))
            .sum();
        let mut movable: Vec<(usize, u32)> = (self.flows.slots.iter().enumerate())
            .filter_map(|(slot, flow)| {
                let flow = flow.as_ref()?;
                (flow.home == self.index && flow.recent > 0).then_some((slot, flow.recent))
            })
            .collect();
        movable.sort_unstable_by_key(|&(_, recent)| std::cmp::Reverse(recent));
        let mut loads: Vec<u32> = (self.mailboxes.iter())
            .map(|mailbox| mailbox.load.load(Relaxed))
            .collect();
        let (full, mut moved) = (u64::from(load), 0);
        for (slot, recent) in movable {
            if load <= FULL_LOAD / 2 {
                break;
            }
            let cost = (full * u64::from(recent) / total) as u32;
            let Some(to) = (0..loads.len())
                .filter(|&to| to != self.index && loads[to] + cost <= FULL_LOAD / 2)
                .max_by_key(|&to| loads[to])
            else {
                continue;
            };
            let Some(flow) = self.flows.take(slot) else {
                continue;
            };
            epoll.delete(flow.socket.as_raw_fd());
            self.given.add(flow.key, to);
            self.outgoing[to].flows.push(flow);
            loads[to] += cost;
            load = load.saturating_sub(cost);
            moved += 1;
        }
        if moved > 0 {
            debug!("udp: {moved} flows handed over to other threads");
        }
    }

    /// Hands over what this worker has for the others.
    fn post(&mut self) {
        for (home, key, seq) in self.flows.closed.drain(..) {
            self.outgoing[home].closed.push((key, seq));
        }
        for (mailbox, parcel) in self.mailboxes.iter().zip(&mut self.outgoing) {
            if !parcel.is_empty() {
                hand_over(mailbox, self.index, parcel, &mut self.given);
            }
        }
    }
}

fn open_flow(agent: &Agent, key: FlowKey, home: usize, now: u64) -> Option<Flow> {
    let header = key.header;
    let Some(service) = agent.udp.get(&header.service) else {
        debug!("udp from {}: unknown service", header.client);
        return None;
    };
    if !service.tunnels.contains(&(key.tunnel as usize)) {
        let (id, edge) = (&service.id, key.edge);
        debug!(
            "{id}: udp from {} through {edge}: not on this tunnel",
            header.client
        );
        return None;
    }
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
            "{}: udp flow {} -> {} on {}",
            service.id,
            header.client,
            upstream.addr,
            std::thread::current().name().unwrap_or_default()
        );
        return Some(Flow {
            key,
            home,
            seq: 0,
            socket,
            prefix,
            upstream: upstream.clone(),
            echo,
            echo_len: header.len(),
            last_seen: now,
            last_reply: now,
            recent: 0,
            stats: Tracked::new(&service.stats),
        });
    }
    debug!("{}: {}: no upstream available", service.id, header.client);
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn key(port: u16) -> FlowKey {
        let client = SocketAddr::from(([203, 0, 113, 9], port));
        let local = SocketAddr::from(([198, 51, 100, 1], 27015));
        FlowKey {
            edge: SocketAddr::from(([10, 0, 0, 1], 5689)),
            header: Header::new(0, 1, client, local),
            tunnel: 0,
        }
    }

    #[test]
    fn numbers_the_records_of_flows_given_away() {
        let mut given = Given::default();
        assert_eq!(given.next(&key(1)), None);
        given.add(key(1), 2);
        given.add(key(2), 3);
        assert_eq!(given.next(&key(1)), Some((2, 1)));
        assert_eq!(given.next(&key(1)), Some((2, 2)));
        assert_eq!(given.next(&key(2)), Some((3, 1)));
        // Records 2 and 3 found the mailbox full: numbering goes on from 1.
        assert_eq!(given.next(&key(1)), Some((2, 3)));
        given.dropped(&key(1), 2);
        given.dropped(&key(1), 3);
        assert_eq!(given.next(&key(1)), Some((2, 2)));
        // Closed after record 1, while 2 was in flight: 2 opens it again over there.
        given.closed(key(1), 2, 1);
        given.closed(key(1), 3, 2);
        assert_eq!(given.next(&key(1)), Some((2, 3)));
        given.closed(key(1), 2, 3);
        assert_eq!(given.next(&key(1)), None);
        assert_eq!(given.next(&key(2)), Some((3, 2)));
    }

    /// Counting empty datagrams, which carry no data, a mailbox holds about its due:
    /// records past it are numbered again, while notices still go. Emptied, it keeps
    /// few parcels.
    #[test]
    fn mailboxes_stay_bounded() {
        let record = size_of::<(FlowKey, u64, Range<usize>)>();
        let payload = [0; 4096];
        // Every other one empty.
        let records = (MAILBOX_BYTES + 2 * PARCEL_BYTES) / (record + payload.len() / 2);
        let mut given = Given(HashMap::from([(key(1), (1, records as u64))]));
        let (mailbox, mut parcel, flow) = (Mailbox::new().unwrap(), Parcel::default(), key(1));
        for seq in 1..=records {
            parcel.request(flow, seq as u64, &payload[..seq % 2 * payload.len()]);
            if parcel.bytes() >= PARCEL_BYTES {
                hand_over(&mailbox, 0, &mut parcel, &mut given);
            }
        }
        parcel.closed.push((key(2), 1));
        hand_over(&mailbox, 0, &mut parcel, &mut given);
        let mut inbox = Vec::new();
        mailbox.collect(&mut inbox);
        let taken: Vec<_> = inbox.iter().flat_map(|p| &p.requests).collect();
        let bytes: usize = taken.iter().map(|(_, _, range)| record + range.len()).sum();
        assert!(bytes <= MAILBOX_BYTES + PARCEL_BYTES);
        assert!(taken.iter().map(|r| r.1).eq(1..=taken.len() as u64));
        assert_eq!(given.next(&flow), Some((1, taken.len() as u64 + 1)));
        assert_eq!(inbox.last().unwrap().closed, [(key(2), 1)]);
        assert!(inbox.len() > SPARE_PARCELS);
        mailbox.collect(&mut inbox);
        assert_eq!(mailbox.queue.lock().unwrap().spare.len(), SPARE_PARCELS);
    }
}
