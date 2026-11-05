//! Limits on the new UDP flows the edge takes through AF_XDP, which nftables never
//! sees: those the NixOS module sets, per client address or IPv6 /64 and per port,
//! in bursts of twice as many. Seeing no replies, a lane takes a flow as established
//! from its first datagram, where conntrack waits for one.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::num::NonZeroU32;
use std::sync::{Arc, Mutex, PoisonError};
use std::time::{Duration, Instant};

use crate::config::XdpLimits;

/// Flows a lane remembers, as many as an agent keeps by default. Beyond, it forgets
/// the half quiet the longest: players send all the time, a flood of new flows only
/// ever forgets itself.
const FLOWS: usize = 16_384;
/// Sources remembered. Only buckets still refilling matter: about a port's burst of
/// new flows at worst, each from its own source, 2000 at the module's default rates.
const SOURCES: usize = 4096;
const LOG_INTERVAL: Duration = Duration::from_secs(60);

/// nftables' `limit rate R/second burst 2R packets`, a token bucket, kept as the
/// time it is full again: one instant per bucket and nothing to refill.
#[derive(Clone, Copy)]
struct Rate {
    interval: Duration,
    burst: Duration,
}

impl Rate {
    fn new(per_second: NonZeroU32) -> Self {
        let interval = Duration::from_secs(1) / per_second.get();
        let burst = interval * per_second.get().saturating_mul(2);
        Self { interval, burst }
    }

    /// The bucket once a flow is taken from it, unless it is empty.
    fn take(self, full_at: Option<Instant>, now: Instant) -> Option<Instant> {
        let at = full_at.map_or(now, |at| at.max(now)) + self.interval;
        (at - now <= self.burst).then_some(at)
    }
}

#[derive(Clone, Copy)]
pub struct Limits {
    per_address: Rate,
    per_port: Rate,
}

impl From<XdpLimits> for Limits {
    fn from(limits: XdpLimits) -> Self {
        Self {
            per_address: Rate::new(limits.per_address),
            per_port: Rate::new(limits.per_port),
        }
    }
}

/// The buckets of all lanes: a client's flows come through several receive queues.
#[derive(Default)]
pub struct Budgets {
    sources: HashMap<IpAddr, Instant>,
    ports: HashMap<u16, Instant>,
    /// Datagrams refused since logged, over the limit per address and per port.
    refused: [u64; 2],
}

impl Budgets {
    fn take(&mut self, limits: &Limits, client: IpAddr, port: u16, now: Instant) -> bool {
        let source = match client {
            IpAddr::V6(ip) => IpAddr::V6(Ipv6Addr::from_bits(ip.to_bits() & (u128::MAX << 64))),
            v4 @ IpAddr::V4(_) => v4,
        };
        // Taken from both or neither: a flood from one source must not use up the
        // port's budget.
        let Some(source_full) = limits
            .per_address
            .take(self.sources.get(&source).copied(), now)
        else {
            self.refused[0] += 1;
            return false;
        };
        let Some(port_full) = limits.per_port.take(self.ports.get(&port).copied(), now) else {
            self.refused[1] += 1;
            return false;
        };
        if self.sources.len() >= SOURCES {
            // Full buckets are as good as none. Past rates keeping more than half of
            // them refilling, all start afresh.
            self.sources.retain(|_, &mut full_at| full_at > now);
            if self.sources.len() >= SOURCES / 2 {
                self.sources.clear();
            }
        }
        self.sources.insert(source, source_full);
        self.ports.insert(port, port_full);
        true
    }
}

/// A lane's flows, by client and listener index, with when they were last seen.
#[derive(Default)]
pub struct Flows(HashMap<(SocketAddr, u16), Instant>);

impl Flows {
    /// Whether a datagram from `client` to `port` of listener `index` goes on: those
    /// of known flows always do, new flows take from their source's and port's
    /// budgets.
    pub fn admit(
        &mut self,
        budgets: &Mutex<Budgets>,
        limits: &Limits,
        client: SocketAddr,
        (index, port): (u16, u16),
        now: Instant,
    ) -> bool {
        if let Some(seen) = self.0.get_mut(&(client, index)) {
            *seen = now;
            return true;
        }
        let mut budgets = budgets.lock().unwrap_or_else(PoisonError::into_inner);
        if !budgets.take(limits, client.ip(), port, now) {
            return false;
        }
        // Not held while forgetting.
        drop(budgets);
        if self.0.len() >= FLOWS {
            self.forget();
        }
        self.0.insert((client, index), now);
        true
    }

    /// Forgets the half of the flows quiet the longest, or more if they tie.
    fn forget(&mut self) {
        let mut seen: Vec<Instant> = self.0.values().copied().collect();
        let count = (seen.len() / 2).max(1);
        let threshold = *seen.select_nth_unstable(count - 1).1;
        self.0.retain(|_, &mut seen| seen > threshold);
    }
}

/// Logs the datagrams refused, every [`LOG_INTERVAL`] some were.
pub async fn log(budgets: Arc<Mutex<Budgets>>) {
    let mut interval = tokio::time::interval(LOG_INTERVAL);
    loop {
        interval.tick().await;
        let mut budgets = budgets.lock().unwrap_or_else(PoisonError::into_inner);
        let [address, port] = std::mem::take(&mut budgets.refused);
        drop(budgets);
        if address + port > 0 {
            info!(
                "xdp: {address} datagrams of new flows over the limit per address, \
                 {port} per port, in the last {}s",
                LOG_INTERVAL.as_secs()
            );
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LIMITS: XdpLimits = XdpLimits {
        per_address: NonZeroU32::new(10).unwrap(),
        per_port: NonZeroU32::new(1000).unwrap(),
    };

    fn client(addr: &str) -> SocketAddr {
        addr.parse().unwrap()
    }

    /// How many of `clients` open a flow to port 7777, listener 0.
    fn admitted(
        flows: &mut Flows,
        budgets: &Mutex<Budgets>,
        limits: XdpLimits,
        clients: impl IntoIterator<Item = SocketAddr>,
        now: Instant,
    ) -> usize {
        let limits = Limits::from(limits);
        clients
            .into_iter()
            .filter(|&c| flows.admit(budgets, &limits, c, (0, 7777), now))
            .count()
    }

    fn ports(ip: &str, ports: std::ops::Range<u16>) -> impl Iterator<Item = SocketAddr> {
        let ip: IpAddr = ip.parse().unwrap();
        ports.map(move |port| SocketAddr::new(ip, port))
    }

    #[test]
    fn a_source_gets_a_burst_of_twice_its_rate_then_its_rate() {
        let (mut flows, budgets, t) = (Flows::default(), Mutex::default(), Instant::now());
        let n = admitted(&mut flows, &budgets, LIMITS, ports("192.0.2.1", 1..30), t);
        assert_eq!(n, 20);
        let n = admitted(&mut flows, &budgets, LIMITS, ports("192.0.2.1", 30..40), t);
        assert_eq!(n, 0);
        let t = t + Duration::from_millis(250);
        let n = admitted(&mut flows, &budgets, LIMITS, ports("192.0.2.1", 40..50), t);
        assert_eq!(n, 2);
        let t = t + Duration::from_secs(2);
        let n = admitted(&mut flows, &budgets, LIMITS, ports("192.0.2.1", 50..80), t);
        assert_eq!(n, 20);
        assert_eq!(budgets.lock().unwrap().refused, [9 + 10 + 8 + 10, 0]);
    }

    #[test]
    fn known_flows_are_never_counted() {
        let (mut flows, budgets, t) = (Flows::default(), Mutex::default(), Instant::now());
        admitted(&mut flows, &budgets, LIMITS, ports("192.0.2.1", 1..30), t);
        let n = admitted(&mut flows, &budgets, LIMITS, ports("192.0.2.1", 1..21), t);
        assert_eq!(n, 20);
        // Another listener, another flow.
        let limits = Limits::from(LIMITS);
        assert!(!flows.admit(&budgets, &limits, client("192.0.2.1:1"), (1, 7777), t));
    }

    #[test]
    fn an_ipv6_64_is_one_source_and_ipv4_addresses_each_one() {
        let (mut flows, budgets, t) = (Flows::default(), Mutex::default(), Instant::now());
        let n = admitted(&mut flows, &budgets, LIMITS, ports("2001:db8::1", 1..15), t);
        let m = admitted(
            &mut flows,
            &budgets,
            LIMITS,
            ports("2001:db8::ffff:2", 1..15),
            t,
        );
        assert_eq!((n, m), (14, 6));
        let n = admitted(
            &mut flows,
            &budgets,
            LIMITS,
            ports("2001:db8:0:1::1", 1..30),
            t,
        );
        assert_eq!(n, 20);
        let n = admitted(&mut flows, &budgets, LIMITS, ports("192.0.2.1", 1..30), t);
        let m = admitted(&mut flows, &budgets, LIMITS, ports("192.0.2.2", 1..30), t);
        assert_eq!((n, m), (20, 20));
    }

    #[test]
    fn a_port_gets_its_own_budget_from_all_sources() {
        let limits = XdpLimits {
            per_port: NonZeroU32::new(5).unwrap(),
            ..LIMITS
        };
        let (mut flows, budgets, t) = (Flows::default(), Mutex::default(), Instant::now());
        let clients = (1..30).map(|i| client(&format!("192.0.2.{i}:1")));
        assert_eq!(admitted(&mut flows, &budgets, limits, clients, t), 10);
        assert_eq!(budgets.lock().unwrap().refused, [0, 19]);
        let limits = Limits::from(limits);
        assert!(flows.admit(&budgets, &limits, client("192.0.2.99:1"), (1, 7778), t));
    }

    #[test]
    fn a_source_over_its_limit_leaves_the_port_budget_alone() {
        let limits = XdpLimits {
            per_port: NonZeroU32::new(15).unwrap(),
            ..LIMITS
        };
        let (mut flows, budgets, t) = (Flows::default(), Mutex::default(), Instant::now());
        let n = admitted(&mut flows, &budgets, limits, ports("192.0.2.1", 1..100), t);
        assert_eq!(n, 20);
        let n = admitted(&mut flows, &budgets, limits, ports("192.0.2.2", 1..100), t);
        assert_eq!(n, 10);
    }

    #[test]
    fn forgetting_spares_the_flows_seen_last() {
        let t = Instant::now();
        let mut flows = Flows::default();
        for i in 0..8 {
            let seen = t + Duration::from_secs(u64::from(i));
            flows.0.insert((client("192.0.2.1:1"), i), seen);
        }
        flows.forget();
        let mut left: Vec<u16> = flows.0.keys().map(|&(_, i)| i).collect();
        left.sort_unstable();
        assert_eq!(left, [4, 5, 6, 7]);
    }

    #[test]
    fn rates_past_a_billion_a_second_are_unlimited() {
        let (rate, t) = (Rate::new(NonZeroU32::MAX), Instant::now());
        let mut full_at = None;
        for _ in 0..100 {
            full_at = rate.take(full_at, t);
            assert_eq!(full_at, Some(t));
        }
    }
}
