//! Public side: accepts clients and forwards everything to the agents.
//!
//! TCP clients each get their own tunnel connection. UDP needs no state at all:
//! datagrams go to the agent as records carrying a [`Header`], and replies carry it
//! back, telling which socket, client and source address to answer with.
//!
//! The configuration can be reloaded: listeners that stay keep their sockets and
//! connections, new connections and datagrams follow the new configuration.

use std::collections::{HashMap, HashSet};
use std::io;
use std::net::{SocketAddr, UdpSocket};
use std::os::fd::AsRawFd;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Instant;

use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

use crate::config::{self, Protocol, Transport};
use crate::proto::{self, Header};
use crate::udp::{Dest, Epoll, Packer, RecvBatch, SendBuf};
use crate::{minecraft, net, splice};

/// What a configuration turns into.
#[derive(Default)]
struct Edge {
    tcp: HashMap<SocketAddr, Arc<TcpService>>,
    /// By the index tunnel headers carry. Indices are never reused: replies in
    /// flight would leave from the wrong socket.
    udp: Vec<Option<UdpListener>>,
    /// The only sources UDP replies are accepted from.
    agents: Vec<SocketAddr>,
}

/// The edge in use, replaced on reload.
type Current = Mutex<Arc<Edge>>;

struct TcpService {
    id: String,
    key: u32,
    agent: SocketAddr,
    /// Minecraft: agents by normalized hostname, for players not going to `agent`.
    hosts: Option<HashMap<String, SocketAddr>>,
}

#[derive(Clone)]
struct UdpListener {
    socket: Arc<UdpSocket>,
    addr: SocketAddr,
    service: u32,
    agent: SocketAddr,
}

/// The running edge, to reload.
pub struct Handle {
    current: Arc<Current>,
    /// UDP listeners, by index.
    epoll: Arc<Epoll>,
    accepting: HashMap<SocketAddr, JoinHandle<()>>,
}

pub fn start(config: &config::Edge) -> io::Result<Handle> {
    let tunnel = Arc::new(net::udp_tunnel()?);
    let mut handle = Handle {
        current: Arc::default(),
        epoll: Arc::new(Epoll::new()?),
        accepting: HashMap::new(),
    };
    handle.apply(config)?;
    let (current, epoll, up_tunnel) =
        (handle.current.clone(), handle.epoll.clone(), tunnel.clone());
    crate::spawn_thread("udp-up", move || {
        clients_to_tunnel(&current, &epoll, &up_tunnel)
    })?;
    let current = handle.current.clone();
    crate::spawn_thread("udp-down", move || tunnel_to_clients(&current, &tunnel))?;
    Ok(handle)
}

impl Handle {
    pub fn reload(&mut self, config: &config::Edge) {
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
                let socket = Arc::new(net::udp_bind(addr, true)?);
                slots.push(Some(UdpListener {
                    socket,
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
            self.epoll.add(listener.socket.as_raw_fd(), index as u64)?;
        }

        for slot in &mut slots[..first_new] {
            let Some(listener) = slot else { continue };
            if let Some(&((service, agent), _)) = udp.get(&listener.addr) {
                (listener.service, listener.agent) = (service, agent);
            } else {
                self.epoll.delete(listener.socket.as_raw_fd());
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
        *self.current.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(Edge {
            tcp: tcp
                .iter()
                .map(|(&addr, (routes, _))| (addr, routes.clone()))
                .collect(),
            udp: slots,
            agents: config.agents.values().copied().map(proto::unmap).collect(),
        });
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

fn clients_to_tunnel(current: &Current, epoll: &Epoll, tunnel: &UdpSocket) -> io::Result<()> {
    let mut batch = RecvBatch::new();
    let mut packer = Packer::new(tunnel.local_addr()?.is_ipv6());
    let mut header = [0; proto::MAX_LEN];
    loop {
        // Taken after the wait, so that it knows the listeners that woke it up.
        let mut edge = None;
        epoll.drain(|index| {
            let edge = edge.get_or_insert_with(|| crate::snapshot(current));
            let Some(Some(listener)) = edge.udp.get(index as usize) else {
                return;
            };
            let n = match batch.recv(listener.socket.as_raw_fd(), false) {
                Ok(n) => n,
                Err(e) => {
                    if e.kind() != io::ErrorKind::WouldBlock {
                        warn!("receive on {}: {e}", listener.addr);
                    }
                    return;
                }
            };
            for i in 0..n {
                let Some(client) = batch.source(i) else {
                    continue;
                };
                let local = SocketAddr::new(
                    batch.destination(i).unwrap_or(listener.addr.ip()),
                    listener.addr.port(),
                );
                let record = Header::new(index as u16, listener.service, client, local);
                let header = &mut header[..record.len()];
                record.write(header);
                packer.push(
                    tunnel.as_raw_fd(),
                    listener.agent,
                    header,
                    batch.datagram(i),
                );
            }
        })?;
        packer.flush(tunnel.as_raw_fd());
    }
}

fn tunnel_to_clients(current: &Current, tunnel: &UdpSocket) -> io::Result<()> {
    let mut batch = RecvBatch::new();
    let mut sends = SendBuf::new();
    // The records of a batch, with their datagram and the range of their payload.
    let mut records = Vec::new();
    loop {
        let n = match batch.recv(tunnel.as_raw_fd(), true) {
            Ok(n) => n,
            Err(e) => {
                debug!("tunnel receive: {e}");
                continue;
            }
        };
        let edge = crate::snapshot(current);
        records.clear();
        for i in 0..n {
            // Anyone can send to this socket: only agents are answered for.
            let from_agent = batch.source(i).map(proto::unmap).is_some_and(|source| {
                edge.agents
                    .iter()
                    .any(|agent| agent.ip() == source.ip() && agent.port() == source.port())
            });
            if !from_agent {
                continue;
            }
            let datagram = batch.datagram(i);
            for (header, payload) in proto::records(datagram) {
                let start = payload.as_ptr().addr() - datagram.as_ptr().addr();
                records.push((header, i, start..start + payload.len()));
            }
        }
        // Agents mix the replies of all services: grouped by listener, each sends its
        // own with as few `sendmmsg` as possible, still in the order received.
        records.sort_unstable_by_key(|(header, i, range)| (header.listener, *i, range.start));
        let mut out = sends.batch();
        let mut sending: Option<(u16, &UdpListener)> = None;
        for (header, i, range) in &records {
            let Some(Some(listener)) = edge.udp.get(usize::from(header.listener)) else {
                continue;
            };
            if sending.is_none_or(|(index, _)| index != header.listener) || out.is_full() {
                if let Some((_, previous)) = sending {
                    out.flush(previous.socket.as_raw_fd(), &[]);
                }
                sending = Some((header.listener, listener));
            }
            let source = header.local.ip();
            let dest = Dest {
                addr: header.client,
                source: (!source.is_unspecified()).then_some(source),
                v6: listener.addr.is_ipv6(),
            };
            out.push(&batch.datagram(*i)[range.clone()], Some(dest));
        }
        if let Some((_, listener)) = sending {
            out.flush(listener.socket.as_raw_fd(), &[]);
        }
    }
}
