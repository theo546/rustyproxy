//! Public side: accepts clients and forwards everything to the agents.
//!
//! TCP clients each get their own tunnel connection. UDP needs no state at all:
//! datagrams go to the agent as records carrying a [`Header`], and replies carry it
//! back, telling which socket, client and source address to answer with. UDP runs on
//! `udp_threads` lanes, each with its own tunnel socket, share of the clients and
//! thread each way, or a single thread on a single CPU. With `xdp`, lanes also take
//! datagrams from AF_XDP sockets, which bypass the kernel's network stack, one per
//! queue of the network cards, and reply through them.
//!
//! The configuration can be reloaded: listeners that stay keep their sockets and
//! connections, new connections and datagrams follow the new configuration.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::ops::Range;
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::config::{self, Protocol, Transport};
use crate::proto::{self, Header};
use crate::udp::{Dest, Epoll, Packer, RecvBatch, SendBuf};
use crate::xdp::{self, Xdp, frame};
use crate::{minecraft, net, splice};

mod limits;
use limits::{Budgets, Flows, Limits};

/// What a configuration turns into.
#[derive(Default)]
struct Edge {
    tcp: HashMap<SocketAddr, Arc<TcpService>>,
    /// By the index tunnel headers carry. Indices are never reused: replies in
    /// flight would leave from the wrong socket.
    udp: Vec<Option<UdpListener>>,
    /// The only sources UDP replies are accepted from.
    agents: Vec<SocketAddr>,
    xdp_limits: Option<Limits>,
}

/// The edge in use, replaced on reload.
type Current = Mutex<Arc<Edge>>;

impl Edge {
    /// The UDP listener of a datagram to `to`, and its index: the one bound to that
    /// address, or else to its family's wildcard, or else to IPv6's, dual-stack.
    fn listener(&self, to: SocketAddr) -> Option<(u16, &UdpListener)> {
        let mut found = None;
        for (index, listener) in self.udp.iter().enumerate() {
            let Some(listener) = listener.as_ref().filter(|l| l.addr.port() == to.port()) else {
                continue;
            };
            let rank = match listener.addr.ip() {
                ip if ip == to.ip() => 0,
                ip if ip.is_unspecified() && ip.is_ipv4() == to.is_ipv4() => 1,
                ip if ip.is_unspecified() && ip.is_ipv6() => 2,
                _ => continue,
            };
            if found.is_none_or(|(best, _, _)| rank < best) {
                found = Some((rank, index as u16, listener));
            }
        }
        found.map(|(_, index, listener)| (index, listener))
    }
}

/// Where a lane's AF_XDP sockets saw clients last, by client and the address it
/// reached: through which socket, and from which MAC address, where replies go.
type Neighbors = Arc<Mutex<HashMap<(IpAddr, IpAddr), (usize, [u8; 6])>>>;

/// Clients remembered at most per lane; beyond, it starts over, replies going
/// through the kernel until it sees them again.
const NEIGHBORS: usize = 65_536;
/// How soon frames that found the driver full are tried again.
const XDP_RETRY: Duration = Duration::from_millis(1);

struct TcpService {
    id: String,
    key: u32,
    agent: SocketAddr,
    /// Minecraft: agents by normalized hostname, for players not going to `agent`.
    hosts: Option<HashMap<String, SocketAddr>>,
}

#[derive(Clone)]
struct UdpListener {
    /// One per lane, bound together: the kernel spreads clients over them.
    sockets: Arc<[UdpSocket]>,
    addr: SocketAddr,
    service: u32,
    agent: SocketAddr,
}

/// The running edge, to reload.
pub struct Handle {
    current: Arc<Current>,
    /// One per lane: its socket of each UDP listener by index, and its tunnel socket
    /// when one thread carries both ways.
    epolls: Arc<[Epoll]>,
    accepting: HashMap<SocketAddr, JoinHandle<()>>,
    xdp: Option<Arc<Mutex<Xdp>>>,
    xdp_interfaces: Vec<String>,
}

pub fn start(config: &config::Edge) -> io::Result<Handle> {
    let lanes = config.udp_threads.get();
    let tunnels = net::udp_tunnels(lanes)?;
    let epolls: Arc<[Epoll]> = tunnels
        .iter()
        .map(|_| Epoll::new())
        .collect::<io::Result<_>>()?;
    // Without it, the kernel carries everything as usual.
    let (xdp, sockets) = match (!config.xdp.is_empty()).then(|| Xdp::start(&config.xdp, lanes)) {
        Some(Ok((xdp, sockets))) => (Some(Arc::new(Mutex::new(xdp))), sockets),
        Some(Err(e)) => {
            warn!("{e}; datagrams go through the kernel's network stack");
            (None, Vec::new())
        }
        None => (None, Vec::new()),
    };
    let mut handle = Handle {
        current: Arc::default(),
        epolls: epolls.clone(),
        accepting: HashMap::new(),
        xdp,
        xdp_interfaces: config.xdp.clone(),
    };
    handle.apply(config)?;
    if let Some(xdp) = handle.xdp.clone() {
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(xdp::REFRESH);
            loop {
                interval.tick().await;
                let mut xdp = xdp.lock().unwrap_or_else(PoisonError::into_inner);
                if let Err(e) = xdp.refresh() {
                    debug!("xdp: {e}");
                }
            }
        });
    }
    let budgets = Arc::<Mutex<Budgets>>::default();
    if handle.xdp.is_some() {
        tokio::spawn(limits::log(budgets.clone()));
    }
    let mut sockets = sockets.into_iter();
    // On a single CPU, a second thread only adds switches, and clients' datagrams that
    // pile up while replies go out pack better.
    let split = std::thread::available_parallelism().is_ok_and(|n| n.get() > 1);
    for (index, tunnel) in tunnels.into_iter().enumerate() {
        let (current, epolls, budgets) = (handle.current.clone(), epolls.clone(), budgets.clone());
        let xdp::Lane { rx, tx } = sockets.next().unwrap_or_default();
        let neighbors = Neighbors::default();
        let replies = (tunnel.try_clone()?, tx, neighbors.clone());
        let replies = if split {
            let current = current.clone();
            crate::spawn_thread(&format!("udp-{index}-down"), move || {
                FromAgents::new(index, replies).run(&current)
            })?;
            None
        } else {
            Some(replies)
        };
        crate::spawn_thread(&format!("udp-{index}"), move || {
            let replies = replies.map(|replies| FromAgents::new(index, replies));
            let to_agents = ToAgents::new(index, tunnel, rx, budgets, neighbors)?;
            to_agents.run(&current, &epolls[index], replies)
        })?;
    }
    Ok(handle)
}

impl Handle {
    pub fn reload(&mut self, config: &config::Edge) {
        if config.udp_threads.get() != self.epolls.len() {
            warn!("reload: udp_threads only changes on restart");
        }
        if config.xdp != self.xdp_interfaces {
            warn!("reload: xdp only changes on restart");
        }
        match self.apply(config) {
            Ok(()) => info!("configuration reloaded"),
            Err(e) => error!("reload: {e}"),
        }
    }

    /// Binds and registers the new listeners before changing anything, so that a
    /// failure leaves the running configuration alone.
    fn apply(&mut self, config: &config::Edge) -> io::Result<()> {
        let Wanted { tcp, udp } = wanted(config)?;
        let mut tcp_listeners = Vec::new();
        for (&addr, &(_, service)) in &tcp {
            if !self.accepting.contains_key(&addr) {
                tcp_listeners.push((addr, net::tcp_listener(addr, false)?, service));
            }
        }
        let mut slots = crate::snapshot(&self.current).udp.clone();
        let kept: HashSet<SocketAddr> = slots.iter().flatten().map(|l| l.addr).collect();
        let first_new = slots.len();
        for (&addr, &((service, agent), _)) in &udp {
            if !kept.contains(&addr) {
                slots.push(Some(UdpListener {
                    sockets: net::udp_group(addr, self.epolls.len(), true)?.into(),
                    addr,
                    service,
                    agent,
                }));
            }
        }
        if slots.len() > usize::from(u16::MAX) + 1 {
            return Err(io::Error::other(
                "udp listener indices are used up, restart",
            ));
        }
        // Until the swap, their events find no listener and come back. On failure,
        // closing the new sockets also takes them out of epoll.
        for (index, listener) in (first_new..).zip(slots[first_new..].iter().flatten()) {
            for (epoll, socket) in self.epolls.iter().zip(listener.sockets.iter()) {
                epoll.add(socket.as_raw_fd(), index as u64)?;
            }
        }

        for slot in &mut slots[..first_new] {
            let Some(listener) = slot else { continue };
            if let Some(&((service, agent), _)) = udp.get(&listener.addr) {
                (listener.service, listener.agent) = (service, agent);
            } else {
                for (epoll, socket) in self.epolls.iter().zip(listener.sockets.iter()) {
                    epoll.delete(socket.as_raw_fd());
                }
                info!("stopped listening on udp {}", listener.addr);
                *slot = None;
            }
        }
        for listener in slots[first_new..].iter().flatten() {
            let service = udp[&listener.addr].1;
            info!(
                "{}: listening on {} {}",
                service.id, service.protocol, listener.addr
            );
        }
        let xdp_listeners = self.xdp.is_some().then(|| {
            let listeners = slots.iter().flatten().map(|listener| {
                let socket = socket2::SockRef::from(&listener.sockets[0]);
                let dual_stack =
                    listener.addr.is_ipv6() && socket.only_v6().is_ok_and(|only| !only);
                (listener.addr, dual_stack)
            });
            listeners.collect()
        });
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(Edge {
            tcp: tcp
                .iter()
                .map(|(&addr, (routes, _))| (addr, routes.clone()))
                .collect(),
            udp: slots,
            agents: config.agents.values().copied().map(proto::unmap).collect(),
            xdp_limits: config.xdp_limits.map(Limits::from),
        });
        // Once the lanes can find the new listeners of what AF_XDP sockets hand over.
        if let (Some(xdp), Some(listeners)) = (&self.xdp, xdp_listeners) {
            let mut xdp = xdp.lock().unwrap_or_else(PoisonError::into_inner);
            // The kernel keeps carrying what AF_XDP sockets do not get.
            if let Err(e) = xdp.listen(listeners) {
                warn!("xdp: {e}");
            }
        }
        self.accepting.retain(|addr, task| {
            let keep = tcp.contains_key(addr);
            if !keep {
                task.abort();
                info!("stopped listening on tcp {addr}");
            }
            keep
        });
        for (addr, listener, service) in tcp_listeners {
            let task = tokio::spawn(accept(listener, addr, self.current.clone()));
            self.accepting.insert(addr, task);
            info!("{}: listening on {} {addr}", service.id, service.protocol);
        }
        Ok(())
    }
}

/// What a configuration asks for, by listening address, each with its service.
struct Wanted<'a> {
    tcp: HashMap<SocketAddr, (Arc<TcpService>, &'a config::EdgeService)>,
    /// Service keys and agents.
    udp: HashMap<SocketAddr, ((u32, SocketAddr), &'a config::EdgeService)>,
}

fn wanted(config: &config::Edge) -> io::Result<Wanted<'_>> {
    let agent = |name: Option<&str>| config.agent(name).map_err(io::Error::other);
    let mut tcp = HashMap::new();
    let mut udp = HashMap::new();
    for service in &config.services {
        let key = proto::service_key(&service.id);
        let default = agent(service.agent.as_deref())?;
        if service.protocol.transport() == Transport::Udp {
            for &addr in &service.listen {
                udp.insert(addr, ((key, default), service));
            }
            continue;
        }
        let hosts = if service.protocol == Protocol::Minecraft {
            let mut hosts = HashMap::new();
            for (host, name) in &service.hosts {
                hosts.insert(minecraft::normalize_host(host), agent(Some(name))?);
            }
            Some(hosts)
        } else {
            None
        };
        let routes = Arc::new(TcpService {
            id: service.id.clone(),
            key,
            agent: default,
            hosts,
        });
        for &addr in &service.listen {
            tcp.insert(addr, (routes.clone(), service));
        }
    }
    Ok(Wanted { tcp, udp })
}

async fn accept(listener: TcpListener, addr: SocketAddr, current: Arc<Current>) {
    loop {
        let (client, peer) = net::accept(&listener).await;
        // A listener being removed gets no more routes.
        let Some(service) = crate::snapshot(&current).tcp.get(&addr).cloned() else {
            continue;
        };
        tokio::spawn(async move {
            let started = Instant::now();
            match forward(&service, &client, peer).await {
                Ok((up, down)) => debug!(
                    "{}: {peer} closed after {:.1?}, {up} B up, {down} B down",
                    service.id,
                    started.elapsed()
                ),
                Err(e) => debug!("{}: {peer}: {e}", service.id),
            }
        });
    }
}

async fn forward(
    service: &TcpService,
    client: &TcpStream,
    peer: SocketAddr,
) -> io::Result<(u64, u64)> {
    let mut agent = service.agent;
    let mut early = Vec::new();
    let mut login = None;
    if let Some(hosts) = &service.hosts {
        let handshake = minecraft::read_handshake(client, &mut early).await?;
        agent = hosts.get(&handshake.host).copied().unwrap_or(agent);
        login = Some(handshake.login);
    }
    let header = Header::new(0, service.key, peer, client.local_addr()?);
    let mut first = vec![0; header.len() + early.len()];
    header.write(&mut first);
    first[header.len()..].copy_from_slice(&early);
    let tunnel = match net::tcp_tunnel(agent, &first).await {
        Ok(tunnel) => tunnel,
        Err(e) => {
            warn!("{}: tunnel to {agent}: {e}", service.id);
            if let Some(login) = login {
                minecraft::reject(client, early, login, "Server unavailable").await?;
            }
            return Ok((0, 0));
        }
    };
    splice::bidirectional(client, &tunnel, None).await
}

/// Epoll tokens of a lane's tunnel socket and, below, of its AF_XDP sockets;
/// listener sockets have their index.
const TUNNEL: u64 = u64::MAX;

/// A lane's clients to the agents, packed through its tunnel socket.
struct ToAgents {
    index: usize,
    tunnel: UdpSocket,
    batch: RecvBatch,
    packer: Packer,
    xdp: Vec<xdp::Rx>,
    /// What `xdp_limits` let through of the AF_XDP sockets' datagrams, and the
    /// budgets of all lanes.
    flows: Flows,
    budgets: Arc<Mutex<Budgets>>,
    /// Shared with the replies' thread, and what this one last put there.
    neighbors: Neighbors,
    told: HashMap<(IpAddr, IpAddr), (usize, [u8; 6])>,
}

impl ToAgents {
    fn new(
        index: usize,
        tunnel: UdpSocket,
        xdp: Vec<xdp::Rx>,
        budgets: Arc<Mutex<Budgets>>,
        neighbors: Neighbors,
    ) -> io::Result<Self> {
        Ok(Self {
            index,
            packer: Packer::new(tunnel.local_addr()?.is_ipv6()),
            tunnel,
            batch: RecvBatch::new(),
            xdp,
            flows: Flows::default(),
            budgets,
            neighbors,
            told: HashMap::new(),
        })
    }

    /// With `replies`, carries them too, on the same thread.
    fn run(
        mut self,
        current: &Current,
        epoll: &Epoll,
        mut replies: Option<FromAgents>,
    ) -> io::Result<()> {
        if replies.is_some() {
            epoll.add(self.tunnel.as_raw_fd(), TUNNEL)?;
        }
        for (k, rx) in (1..).zip(&self.xdp) {
            epoll.add(rx.fd(), TUNNEL - k)?;
        }
        loop {
            // Taken after the wait, so that it knows the listeners that woke it up.
            let mut edge = None;
            let retry = (replies.as_ref())
                .is_some_and(FromAgents::waiting)
                .then_some(XDP_RETRY);
            epoll.drain(retry, |tokens| {
                let edge = edge.get_or_insert_with(|| crate::snapshot(current));
                for &token in tokens {
                    if let (TUNNEL, Some(replies)) = (token, &mut replies) {
                        // What clients sent so far leaves first: a batch of replies
                        // takes a while to send.
                        self.packer.flush(self.tunnel.as_raw_fd());
                        replies.on_agents(edge);
                    } else if let Some(Some(listener)) = edge.udp.get(token as usize) {
                        self.on_clients(listener, token as u16);
                    } else if let Some(k) = (TUNNEL - token).checked_sub(1)
                        && (k as usize) < self.xdp.len()
                    {
                        self.on_xdp(edge, k as usize);
                    }
                }
            })?;
            self.packer.flush(self.tunnel.as_raw_fd());
            if let Some(replies) = &mut replies {
                replies.flush_xdp();
            }
        }
    }

    fn on_clients(&mut self, listener: &UdpListener, index: u16) {
        let n = match self.batch.recv(listener.sockets[self.index].as_raw_fd()) {
            Ok(n) => n,
            Err(e) => {
                if e.kind() != io::ErrorKind::WouldBlock {
                    warn!("receive on {}: {e}", listener.addr);
                }
                return;
            }
        };
        let mut header = [0; proto::MAX_LEN];
        for i in 0..n {
            let Some(client) = self.batch.source(i) else {
                continue;
            };
            let local = SocketAddr::new(
                self.batch.destination(i).unwrap_or(listener.addr.ip()),
                listener.addr.port(),
            );
            let record = Header::new(index, listener.service, client, local);
            let header = &mut header[..record.len()];
            record.write(header);
            for datagram in self.batch.datagrams(i) {
                self.packer
                    .push(self.tunnel.as_raw_fd(), listener.agent, header, datagram);
            }
        }
    }

    /// Frames from AF_XDP socket `k`: what the kernel would have handed the
    /// listeners' sockets, but for frames with errors, dropped as it would drop them.
    fn on_xdp(&mut self, edge: &Edge, k: usize) {
        let Self {
            tunnel,
            packer,
            xdp,
            flows,
            budgets,
            neighbors,
            told,
            ..
        } = self;
        let mut header = [0; proto::MAX_LEN];
        let limits = edge.xdp_limits.map(|limits| (limits, Instant::now()));
        xdp[k].recv(|frame| {
            let Some(datagram) = frame::parse(frame) else {
                return;
            };
            let Some((index, listener)) = edge.listener(datagram.destination) else {
                return;
            };
            let listener_port = (index, datagram.destination.port());
            if let Some((limits, now)) = &limits
                && !flows.admit(budgets, limits, datagram.source, listener_port, *now)
            {
                return;
            }
            let (client, neighbor) = (
                (datagram.source.ip(), datagram.destination.ip()),
                (k, datagram.peer),
            );
            if told.get(&client) != Some(&neighbor) {
                if told.len() == NEIGHBORS {
                    told.clear();
                }
                told.insert(client, neighbor);
                let mut shared = neighbors.lock().unwrap_or_else(PoisonError::into_inner);
                if shared.len() >= NEIGHBORS {
                    shared.clear();
                }
                shared.insert(client, neighbor);
            }
            let record = Header::new(
                index,
                listener.service,
                datagram.source,
                datagram.destination,
            );
            let header = &mut header[..record.len()];
            record.write(header);
            packer.push(tunnel.as_raw_fd(), listener.agent, header, datagram.payload);
        });
    }
}

/// The agents' replies to a lane's clients, through its tunnel socket.
struct FromAgents {
    index: usize,
    tunnel: UdpSocket,
    batch: RecvBatch,
    sends: SendBuf,
    /// The records of a batch from the agents, with their datagram and the range of
    /// their payload.
    records: Vec<(Header, usize, Range<usize>)>,
    xdp: Vec<xdp::Tx>,
    neighbors: Neighbors,
}

impl FromAgents {
    fn new(index: usize, (tunnel, xdp, neighbors): (UdpSocket, Vec<xdp::Tx>, Neighbors)) -> Self {
        Self {
            index,
            tunnel,
            batch: RecvBatch::new(),
            sends: SendBuf::new(),
            records: Vec::new(),
            xdp,
            neighbors,
        }
    }

    fn run(mut self, current: &Current) -> io::Result<()> {
        let epoll = Epoll::new()?;
        epoll.add(self.tunnel.as_raw_fd(), TUNNEL)?;
        loop {
            let mut edge = None;
            let retry = self.waiting().then_some(XDP_RETRY);
            epoll.drain(retry, |_| {
                self.on_agents(edge.get_or_insert_with(|| crate::snapshot(current)));
            })?;
            self.flush_xdp();
        }
    }

    /// Whether frames wait for a driver that had no room for them.
    fn waiting(&self) -> bool {
        self.xdp.iter().any(xdp::Tx::waiting)
    }

    fn flush_xdp(&mut self) {
        for tx in &mut self.xdp {
            tx.flush();
        }
    }

    fn on_agents(&mut self, edge: &Edge) {
        let n = match self.batch.recv(self.tunnel.as_raw_fd()) {
            Ok(n) => n,
            Err(e) => {
                if e.kind() != io::ErrorKind::WouldBlock {
                    debug!("tunnel receive: {e}");
                }
                return;
            }
        };
        self.records.clear();
        for i in 0..n {
            // Anyone can send to this socket: only agents are answered for.
            let from_agent = self
                .batch
                .source(i)
                .map(proto::unmap)
                .is_some_and(|source| {
                    edge.agents
                        .iter()
                        .any(|agent| agent.ip() == source.ip() && agent.port() == source.port())
                });
            if !from_agent {
                continue;
            }
            let data = self.batch.data(i);
            for (header, payload) in self.batch.datagrams(i).flat_map(proto::records) {
                let start = payload.as_ptr().addr() - data.as_ptr().addr();
                self.records.push((header, i, start..start + payload.len()));
            }
        }
        // Agents mix the replies of all services: grouped by listener, each sends its
        // own with as few `sendmmsg` as possible, still in the order received.
        self.records
            .sort_unstable_by_key(|(header, i, range)| (header.listener, *i, range.start));
        let mut out = self.sends.batch();
        let mut sending: Option<(u16, &UdpSocket)> = None;
        // Locked once for the batch, only when there are AF_XDP sockets.
        let neighbors = (!self.xdp.is_empty()).then(|| {
            self.neighbors
                .lock()
                .unwrap_or_else(PoisonError::into_inner)
        });
        for (header, i, range) in &self.records {
            let Some(Some(listener)) = edge.udp.get(usize::from(header.listener)) else {
                continue;
            };
            let payload = &self.batch.data(*i)[range.clone()];
            // Clients AF_XDP sockets saw get their replies through them, where the
            // frame fits and one is free.
            let client = (header.client.ip(), header.local.ip());
            if let Some(&(k, peer)) = neighbors.as_ref().and_then(|n| n.get(&client)) {
                let tx = &mut self.xdp[k];
                let macs = [peer, tx.mac];
                if tx.send(|frame| frame::build(frame, macs, header.local, header.client, payload))
                {
                    continue;
                }
            }
            let socket = &listener.sockets[self.index];
            if sending.is_none_or(|(index, _)| index != header.listener) || out.is_full() {
                if let Some((_, previous)) = sending {
                    // Replies queued for AF_XDP came first, and leave first.
                    self.xdp.iter_mut().for_each(xdp::Tx::flush);
                    out.flush(previous.as_raw_fd(), &[]);
                }
                sending = Some((header.listener, socket));
            }
            let source = header.local.ip();
            let dest = Dest {
                addr: header.client,
                source: (!source.is_unspecified()).then_some(source),
                v6: listener.addr.is_ipv6(),
            };
            out.push(payload, Some(dest));
        }
        if let Some((_, socket)) = sending {
            self.xdp.iter_mut().for_each(xdp::Tx::flush);
            out.flush(socket.as_raw_fd(), &[]);
        }
        drop(neighbors);
        self.flush_xdp();
    }
}
