use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::num::{NonZeroU32, NonZeroUsize};
use std::path::Path;

use serde::Deserialize;

use crate::{minecraft, proto};

#[derive(Deserialize)]
#[serde(tag = "role", rename_all = "lowercase")]
pub enum Config {
    Edge(Edge),
    Agent(Agent),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Edge {
    /// Agents by name, reached through the private link.
    pub agents: HashMap<String, SocketAddr>,
    /// UDP lanes. Each packs the datagrams of its own clients together, so that one
    /// sends the fewest packets: the default, as tunnels pay per packet.
    #[serde(default = "default_lanes")]
    pub udp_threads: NonZeroUsize,
    /// Network interfaces whose UDP datagrams to the listeners go through AF_XDP.
    #[serde(default)]
    pub xdp: Vec<String>,
    /// Limits on new UDP flows through AF_XDP, which nftables never sees.
    pub xdp_limits: Option<XdpLimits>,
    pub services: Vec<EdgeService>,
}

/// New flows a second, in bursts of twice as many.
#[derive(Clone, Copy, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct XdpLimits {
    /// From one IPv4 address or IPv6 /64.
    pub per_address: NonZeroU32,
    /// To one port, all clients together.
    pub per_port: NonZeroU32,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EdgeService {
    pub id: String,
    pub protocol: Protocol,
    pub listen: Vec<SocketAddr>,
    /// Name of the agent to forward to, which can be left out with a single agent.
    pub agent: Option<String>,
    /// Minecraft: agents by hostname, for players not going to `agent`.
    #[serde(default)]
    pub hosts: HashMap<String, String>,
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    Minecraft,
}

impl Protocol {
    pub const fn transport(self) -> Transport {
        match self {
            Self::Udp => Transport::Udp,
            Self::Tcp | Self::Minecraft => Transport::Tcp,
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    Tcp,
    Udp,
}

impl std::fmt::Display for Protocol {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Tcp => "tcp",
            Self::Udp => "udp",
            Self::Minecraft => "minecraft",
        })
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Agent {
    /// Where edges reach the agent, by name.
    pub tunnels: HashMap<String, Tunnel>,
    /// Firewall mark applied to transparent upstream sockets.
    pub mark: Option<u32>,
    #[serde(default = "default_udp_timeout")]
    pub udp_timeout_secs: u64,
    /// Beyond this many UDP flows, the least active half is closed.
    #[serde(default = "default_udp_max_flows")]
    pub udp_max_flows: usize,
    /// UDP workers, one per CPU by default.
    pub udp_threads: Option<NonZeroUsize>,
    /// io_uring for UDP upstream sockets, when the kernel allows it.
    #[serde(default = "yes")]
    pub udp_io_uring: bool,
    pub services: Vec<AgentService>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Tunnel {
    /// For both TCP and UDP.
    pub address: SocketAddr,
    /// Ids of the services reached through it, TCP and UDP alike.
    pub services: Vec<String>,
}

#[derive(Deserialize)]
#[serde(tag = "protocol", rename_all = "lowercase", deny_unknown_fields)]
pub enum AgentService {
    Tcp {
        id: String,
        upstreams: Vec<Upstream>,
    },
    Udp {
        id: String,
        upstreams: Vec<Upstream>,
    },
    Minecraft {
        id: String,
        hosts: HashMap<String, Vec<Upstream>>,
    },
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Upstream {
    pub address: String,
    #[serde(default)]
    pub priority: i32,
    pub proxy_protocol: Option<ProxyVersion>,
    #[serde(default)]
    pub transparent: bool,
}

#[derive(Clone, Copy, Deserialize, PartialEq)]
#[serde(rename_all = "lowercase")]
pub enum ProxyVersion {
    V1,
    V2,
}

const fn default_udp_timeout() -> u64 {
    60
}

const fn default_udp_max_flows() -> usize {
    16384
}

const fn default_lanes() -> NonZeroUsize {
    NonZeroUsize::MIN
}

const fn yes() -> bool {
    true
}

pub fn load(path: &Path) -> Result<Config, String> {
    std::fs::read_to_string(path)
        .map_err(|e| e.to_string())
        .and_then(|text| parse(&text))
        .map_err(|e| format!("{}: {e}", path.display()))
}

fn parse(text: &str) -> Result<Config, String> {
    let config = serde_json::from_str(text).map_err(|e| e.to_string())?;
    match &config {
        Config::Edge(edge) => edge.validate(),
        Config::Agent(agent) => agent.validate(),
    }?;
    Ok(config)
}

impl Edge {
    /// The agent named `name`, or the only one.
    pub fn agent(&self, name: Option<&str>) -> Result<SocketAddr, String> {
        if let Some(name) = name {
            return self
                .agents
                .get(name)
                .copied()
                .ok_or_else(|| format!("unknown agent {name}"));
        }
        let mut agents = self.agents.values();
        match (agents.next(), agents.next()) {
            (Some(&agent), None) => Ok(agent),
            _ => Err("several agents: each service must name its own".into()),
        }
    }

    fn validate(&self) -> Result<(), String> {
        if self.agents.is_empty() {
            return Err("no agents".into());
        }
        if self.services.is_empty() {
            return Err("no services".into());
        }
        if self.xdp_limits.is_some() && self.xdp.is_empty() {
            return Err("xdp_limits without xdp".into());
        }
        // Ids only need to be unique on each agent, which checks its own: two agents
        // may well each have a "game" service.
        let mut listening = HashSet::new();
        for service in &self.services {
            let id = &service.id;
            let transport = service.protocol.transport();
            if service.listen.is_empty() {
                return Err(format!("service {id}: no listen address"));
            }
            if let Some(addr) = service
                .listen
                .iter()
                .find(|&&addr| !listening.insert((transport, addr)))
            {
                return Err(format!("service {id}: {addr} is already listened on"));
            }
            self.agent(service.agent.as_deref())
                .map_err(|e| format!("service {id}: {e}"))?;
            if !service.hosts.is_empty() && service.protocol != Protocol::Minecraft {
                return Err(format!("service {id}: hosts are for minecraft services"));
            }
            if service.hosts.contains_key("*") {
                return Err(format!("service {id}: other hosts go to agent, not \"*\""));
            }
            check_hosts(id, service.hosts.keys())?;
            for agent in service.hosts.values() {
                self.agent(Some(agent))
                    .map_err(|e| format!("service {id}: {e}"))?;
            }
        }
        Ok(())
    }
}

impl Agent {
    fn validate(&self) -> Result<(), String> {
        if self.services.is_empty() {
            return Err("no services".into());
        }
        if self.udp_timeout_secs == 0 || self.udp_max_flows == 0 {
            return Err("udp_timeout_secs and udp_max_flows must be positive".into());
        }
        // Service ids travel as 32-bit hashes, so collisions must be rejected up front.
        let mut ids = HashMap::new();
        for service in &self.services {
            let (id, protocol) = (service.id(), service.protocol());
            if let Some(other) = ids.insert((protocol.transport(), proto::service_key(id)), id) {
                return Err(if other == id {
                    format!("service {id}: duplicate {protocol} service")
                } else {
                    format!("services {id} and {other} have colliding ids, rename one")
                });
            }
            match service {
                AgentService::Tcp { upstreams, .. } => check_upstreams(id, upstreams)?,
                AgentService::Udp { upstreams, .. } => {
                    check_upstreams(id, upstreams)?;
                    if upstreams
                        .iter()
                        .any(|u| u.proxy_protocol == Some(ProxyVersion::V1))
                    {
                        return Err(format!(
                            "service {id}: PROXY protocol v1 does not support UDP"
                        ));
                    }
                }
                AgentService::Minecraft { hosts, .. } => {
                    if hosts.is_empty() {
                        return Err(format!("service {id}: no hosts"));
                    }
                    check_hosts(id, hosts.keys())?;
                    for upstreams in hosts.values() {
                        check_upstreams(id, upstreams)?;
                    }
                }
            }
        }
        self.check_tunnels()
    }

    /// A tunnel may list no services: a reload can turn its edge away, without a
    /// restart.
    fn check_tunnels(&self) -> Result<(), String> {
        if self.tunnels.is_empty() {
            return Err("no tunnels".into());
        }
        let mut addresses = HashSet::new();
        for (name, tunnel) in &self.tunnels {
            if !addresses.insert(tunnel.address) {
                return Err(format!(
                    "tunnel {name}: {} is already listened on",
                    tunnel.address
                ));
            }
            if let Some(id) = (tunnel.services.iter())
                .find(|&id| !self.services.iter().any(|service| service.id() == id))
            {
                return Err(format!("tunnel {name}: unknown service {id}"));
            }
        }
        if let Some(service) = self.services.iter().find(|service| {
            !(self.tunnels.values())
                .any(|tunnel| tunnel.services.iter().any(|id| id == service.id()))
        }) {
            return Err(format!("service {}: on no tunnel", service.id()));
        }
        Ok(())
    }
}

impl AgentService {
    pub fn id(&self) -> &str {
        match self {
            Self::Tcp { id, .. } | Self::Udp { id, .. } | Self::Minecraft { id, .. } => id,
        }
    }

    pub const fn protocol(&self) -> Protocol {
        match self {
            Self::Tcp { .. } => Protocol::Tcp,
            Self::Udp { .. } => Protocol::Udp,
            Self::Minecraft { .. } => Protocol::Minecraft,
        }
    }
}

/// Hostnames are matched once normalized, so two of them must not normalize alike.
fn check_hosts<'a>(id: &str, hosts: impl Iterator<Item = &'a String>) -> Result<(), String> {
    let mut seen = HashSet::new();
    for host in hosts {
        if !seen.insert(minecraft::normalize_host(host)) {
            return Err(format!("service {id}: duplicate host {host}"));
        }
    }
    Ok(())
}

/// Names are resolved later, but `host:port` can be checked already.
fn check_upstreams(id: &str, upstreams: &[Upstream]) -> Result<(), String> {
    if upstreams.is_empty() {
        return Err(format!("service {id}: no upstreams"));
    }
    for Upstream { address, .. } in upstreams {
        if address
            .rsplit_once(':')
            .is_none_or(|(_, port)| port.parse::<u16>().is_err())
        {
            return Err(format!("service {id}: {address} is not host:port"));
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    /// One configuration per line, then `=>` and the error it gets, if any.
    const CASES: &str = r#"
{"role":"edge","agents":{"a":"10.0.0.1:1"},"services":[{"id":"g","protocol":"tcp","listen":["[::]:1"]},{"id":"g","protocol":"udp","listen":["[::]:1"]}]} =>
{"role":"edge","agents":{"a":"10.0.0.1:1","b":"10.0.0.2:1"},"services":[{"id":"g","protocol":"minecraft","listen":["[::]:1"],"agent":"a","hosts":{"new.example":"b"}},{"id":"g","protocol":"udp","listen":["[::]:2"],"agent":"b"}]} =>
{"role":"edge","agents":{},"services":[{"id":"g","protocol":"tcp","listen":["[::]:1"]}]} => no agents
{"role":"edge","agents":{"a":"10.0.0.1:1"},"services":[]} => no services
{"role":"edge","agents":{"a":"10.0.0.1:1"},"services":[{"id":"g","protocol":"tcp","listen":[]}]} => no listen address
{"role":"edge","agents":{"a":"10.0.0.1:1"},"services":[{"id":"g","protocol":"tcp","listen":["[::]:1"]},{"id":"h","protocol":"minecraft","listen":["[::]:1"]}]} => already listened on
{"role":"edge","agents":{"a":"10.0.0.1:1"},"services":[{"id":"g","protocol":"tcp","listen":["[::]:1"],"agent":"c"}]} => unknown agent c
{"role":"edge","agents":{"a":"10.0.0.1:1","b":"10.0.0.2:1"},"services":[{"id":"g","protocol":"tcp","listen":["[::]:1"]}]} => several agents
{"role":"edge","agents":{"a":"10.0.0.1:1"},"services":[{"id":"g","protocol":"tcp","listen":["[::]:1"],"hosts":{"x":"a"}}]} => hosts are for minecraft
{"role":"edge","agents":{"a":"10.0.0.1:1"},"services":[{"id":"g","protocol":"minecraft","listen":["[::]:1"],"hosts":{"*":"a"}}]} => not "*"
{"role":"edge","agents":{"a":"10.0.0.1:1"},"services":[{"id":"g","protocol":"minecraft","listen":["[::]:1"],"hosts":{"X.example":"a","x.example.":"a"}}]} => duplicate host
{"role":"edge","agents":{"a":"10.0.0.1:1"},"services":[{"id":"g","protocol":"minecraft","listen":["[::]:1"],"hosts":{"x":"c"}}]} => unknown agent c
{"role":"edge","agents":{"a":"10.0.0.1:1"},"services":[{"id":"g","protocol":"tcp","listen":["[::]:1"],"listn":[]}]} => unknown field
{"role":"edge","agents":{"a":"10.0.0.1:1"},"xdp":["eth0"],"xdp_limits":{"per_address":10,"per_port":1000},"services":[{"id":"g","protocol":"udp","listen":["[::]:1"]}]} =>
{"role":"edge","agents":{"a":"10.0.0.1:1"},"xdp_limits":{"per_address":10,"per_port":1000},"services":[{"id":"g","protocol":"udp","listen":["[::]:1"]}]} => xdp_limits without xdp
{"role":"edge","agents":{"a":"10.0.0.1:1"},"xdp":["eth0"],"xdp_limits":{"per_address":0,"per_port":1000},"services":[{"id":"g","protocol":"udp","listen":["[::]:1"]}]} => nonzero
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g","mc"]}},"services":[{"id":"g","protocol":"tcp","upstreams":[{"address":"[::1]:1"}]},{"id":"g","protocol":"udp","upstreams":[{"address":"name.example:1"}]},{"id":"mc","protocol":"minecraft","hosts":{"*":[{"address":"10.0.0.9:1"}]}}]} =>
{"role":"agent","tunnels":{"a":{"address":"10.0.0.1:1","services":["g","mc"]},"b":{"address":"10.0.1.1:1","services":["g"]},"c":{"address":"10.0.2.1:1","services":[]}},"services":[{"id":"g","protocol":"tcp","upstreams":[{"address":"[::1]:1"}]},{"id":"g","protocol":"udp","upstreams":[{"address":"name.example:1"}]},{"id":"mc","protocol":"minecraft","hosts":{"*":[{"address":"10.0.0.9:1"}]}}]} =>
{"role":"agent","tunnel":"10.0.0.1:1","services":[{"id":"g","protocol":"tcp","upstreams":[{"address":"[::1]:1"}]},{"id":"g","protocol":"udp","upstreams":[{"address":"name.example:1"}]},{"id":"mc","protocol":"minecraft","hosts":{"*":[{"address":"10.0.0.9:1"}]}}]} => unknown field `tunnel`
{"role":"agent","tunnels":{},"services":[{"id":"g","protocol":"tcp","upstreams":[{"address":"[::1]:1"}]},{"id":"g","protocol":"udp","upstreams":[{"address":"name.example:1"}]},{"id":"mc","protocol":"minecraft","hosts":{"*":[{"address":"10.0.0.9:1"}]}}]} => no tunnels
{"role":"agent","tunnels":{"a":{"address":"10.0.0.1:1","services":["g"]},"b":{"address":"10.0.0.1:1","services":["mc"]}},"services":[{"id":"g","protocol":"tcp","upstreams":[{"address":"[::1]:1"}]},{"id":"g","protocol":"udp","upstreams":[{"address":"name.example:1"}]},{"id":"mc","protocol":"minecraft","hosts":{"*":[{"address":"10.0.0.9:1"}]}}]} => 10.0.0.1:1 is already listened on
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g","mc","x"]}},"services":[{"id":"g","protocol":"tcp","upstreams":[{"address":"[::1]:1"}]},{"id":"g","protocol":"udp","upstreams":[{"address":"name.example:1"}]},{"id":"mc","protocol":"minecraft","hosts":{"*":[{"address":"10.0.0.9:1"}]}}]} => tunnel t: unknown service x
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g"]}},"services":[{"id":"g","protocol":"tcp","upstreams":[{"address":"[::1]:1"}]},{"id":"g","protocol":"udp","upstreams":[{"address":"name.example:1"}]},{"id":"mc","protocol":"minecraft","hosts":{"*":[{"address":"10.0.0.9:1"}]}}]} => service mc: on no tunnel
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g"]}},"services":[]} => no services
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g"]}},"udp_threads":0,"services":[{"id":"g","protocol":"udp","upstreams":[{"address":"10.0.0.9:1"}]}]} => nonzero
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g"]}},"udp_timeout_secs":0,"services":[{"id":"g","protocol":"udp","upstreams":[{"address":"10.0.0.9:1"}]}]} => must be positive
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g"]}},"udp_max_flows":0,"services":[{"id":"g","protocol":"udp","upstreams":[{"address":"10.0.0.9:1"}]}]} => must be positive
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g"]}},"services":[{"id":"g","protocol":"tcp","upstreams":[{"address":"10.0.0.9:1"}]},{"id":"g","protocol":"minecraft","hosts":{"x":[{"address":"10.0.0.9:1"}]}}]} => duplicate minecraft service
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g"]}},"services":[{"id":"g","protocol":"tcp","upstreams":[]}]} => no upstreams
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g"]}},"services":[{"id":"g","protocol":"tcp","upstreams":[{"address":"10.0.0.9"}]}]} => is not host:port
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g"]}},"services":[{"id":"g","protocol":"minecraft","hosts":{}}]} => no hosts
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g"]}},"services":[{"id":"g","protocol":"minecraft","hosts":{"X":[{"address":"10.0.0.9:1"}],"x.":[{"address":"10.0.0.9:1"}]}}]} => duplicate host
{"role":"agent","tunnels":{"t":{"address":"10.0.0.1:1","services":["g"]}},"services":[{"id":"g","protocol":"udp","upstreams":[{"address":"10.0.0.9:1","proxy_protocol":"v1"}]}]} => v1 does not support UDP
"#;

    #[test]
    fn validates_configurations() {
        for case in CASES.lines().filter(|line| !line.is_empty()) {
            let (json, error) = case.split_once(" =>").unwrap();
            match (super::parse(json), error.trim()) {
                (Ok(_), "") => {}
                (Err(e), error) if !error.is_empty() && e.contains(error) => {}
                (result, error) => panic!("{json}: {:?}, expected {error:?}", result.err()),
            }
        }
    }
}
