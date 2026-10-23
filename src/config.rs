use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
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
    pub services: Vec<EdgeService>,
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
    /// Address the agent listens on for both TCP and UDP tunnel traffic.
    pub tunnel: SocketAddr,
    /// Firewall mark applied to transparent upstream sockets.
    pub mark: Option<u32>,
    #[serde(default = "default_udp_timeout")]
    pub udp_timeout_secs: u64,
    /// Beyond this many UDP flows, the least active half is closed.
    #[serde(default = "default_udp_max_flows")]
    pub udp_max_flows: usize,
    pub services: Vec<AgentService>,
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

pub fn load(path: &Path) -> Result<Config, String> {
    let load = || {
        let text = std::fs::read_to_string(path).map_err(|e| e.to_string())?;
        let config = serde_json::from_str(&text).map_err(|e| e.to_string())?;
        match &config {
            Config::Edge(edge) => edge.validate(),
            Config::Agent(agent) => agent.validate(),
        }?;
        Ok(config)
    };
    load().map_err(|e: String| format!("{}: {e}", path.display()))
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
