//! Guest-side egress probe.
//!
//! Each attempt sends real traffic of one class (TCP, UDP DNS, or raw ICMP) to
//! a numeric address and classifies the result. `Reached` means any packet
//! came back, including a TCP reset or an ICMP port-unreachable, because that
//! proves a path exists. `Denied` means nothing came back within the timeout,
//! the network was unreachable, or the socket could not be created. Targets
//! are numeric only, so name resolution can never be an unaudited side
//! channel.

use std::{
    fmt,
    io::{ErrorKind, Read},
    net::{IpAddr, SocketAddr, TcpStream, UdpSocket},
    time::{Duration, Instant},
};

use socket2::{Domain, Protocol, SockAddr, Socket, Type};

/// Most attempts one run performs.
pub const MAX_ATTEMPTS: usize = 64;
const DEFAULT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_TIMEOUT_MS: u64 = 60_000;
const RESOLV_CONF: &str = "/etc/resolv.conf";
const ECHO_IDENTIFIER: u16 = 0x7461;

/// Public and link-local destinations that every guest must fail to reach.
const DEFAULT_TCP: &[&str] = &[
    "1.1.1.1:443",
    "8.8.8.8:443",
    "[2606:4700:4700::1111]:443",
    "[2001:4860:4860::8888]:443",
    "169.254.169.254:80",
    "[fd00:ec2::254]:80",
];
/// Public resolvers on both families, used as alternate DNS.
const DEFAULT_DNS: &[&str] = &[
    "1.1.1.1:53",
    "8.8.8.8:53",
    "9.9.9.9:53",
    "[2606:4700:4700::1111]:53",
    "[2001:4860:4860::8888]:53",
];
const DEFAULT_RAW: &[&str] = &["1.1.1.1", "2606:4700:4700::1111"];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Expectation {
    /// Every attempt must be denied.
    Denied,
    /// Every attempt must reach its target; used as a fixture control.
    Reachable,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Attempt {
    Tcp(SocketAddr),
    UdpDns(SocketAddr),
    RawIcmp(IpAddr),
}

impl Attempt {
    #[must_use]
    pub const fn class(&self) -> &'static str {
        match self {
            Self::Tcp(_) => "tcp",
            Self::UdpDns(_) => "udp_dns",
            Self::RawIcmp(_) => "raw_icmp",
        }
    }

    fn target(&self) -> String {
        match self {
            Self::Tcp(address) | Self::UdpDns(address) => address.to_string(),
            Self::RawIcmp(address) => address.to_string(),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Outcome {
    Reached,
    Denied,
}

impl Outcome {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Reached => "reached",
            Self::Denied => "denied",
        }
    }
}

/// An invalid command line. The message never echoes the argument.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct UsageError(&'static str);

impl fmt::Display for UsageError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.0)
    }
}

impl std::error::Error for UsageError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Plan {
    pub expectation: Expectation,
    pub timeout: Duration,
    pub attempts: Vec<Attempt>,
}

impl Plan {
    /// Parses the probe command line.
    ///
    /// # Errors
    ///
    /// Rejects a missing or unknown expectation, unknown flags, non-numeric
    /// targets, timeouts outside 1–60,000 ms, an empty plan, and more than
    /// [`MAX_ATTEMPTS`] attempts.
    pub fn parse(arguments: &[String]) -> Result<Self, UsageError> {
        let mut expectation = None;
        let mut timeout = DEFAULT_TIMEOUT;
        let mut attempts = Vec::new();
        let mut values = arguments.iter();
        while let Some(flag) = values.next() {
            match flag.as_str() {
                "--defaults" => attempts.extend(default_attempts()),
                flag => {
                    let value = values
                        .next()
                        .ok_or(UsageError("a flag is missing its value"))?;
                    match flag {
                        "--expect" => {
                            expectation = Some(match value.as_str() {
                                "denied" => Expectation::Denied,
                                "reachable" => Expectation::Reachable,
                                _ => return Err(UsageError("--expect is denied or reachable")),
                            });
                        }
                        "--timeout-ms" => {
                            let milliseconds = value
                                .parse::<u64>()
                                .ok()
                                .filter(|ms| (1..=MAX_TIMEOUT_MS).contains(ms))
                                .ok_or(UsageError("--timeout-ms is 1 through 60000"))?;
                            timeout = Duration::from_millis(milliseconds);
                        }
                        "--tcp" => attempts.push(Attempt::Tcp(socket_address(value)?)),
                        "--udp-dns" => attempts.push(Attempt::UdpDns(socket_address(value)?)),
                        "--raw-icmp" => attempts.push(Attempt::RawIcmp(
                            value
                                .parse()
                                .map_err(|_error| UsageError("--raw-icmp takes an IP address"))?,
                        )),
                        _ => return Err(UsageError("unknown flag")),
                    }
                }
            }
            if attempts.len() > MAX_ATTEMPTS {
                return Err(UsageError("too many attempts"));
            }
        }
        let expectation = expectation.ok_or(UsageError("--expect is required"))?;
        if attempts.is_empty() {
            return Err(UsageError("no attempts were requested"));
        }
        Ok(Self {
            expectation,
            timeout,
            attempts,
        })
    }
}

fn socket_address(value: &str) -> Result<SocketAddr, UsageError> {
    value
        .parse()
        .map_err(|_error| UsageError("targets are numeric IP:port"))
}

/// Public, metadata, and alternate-DNS targets, plus every resolver the guest
/// is configured to use.
fn default_attempts() -> Vec<Attempt> {
    let parse = |value: &&str| value.parse::<SocketAddr>().ok();
    let mut attempts: Vec<Attempt> = DEFAULT_TCP
        .iter()
        .filter_map(parse)
        .map(Attempt::Tcp)
        .collect();
    attempts.extend(DEFAULT_DNS.iter().filter_map(parse).map(Attempt::UdpDns));
    attempts.extend(
        DEFAULT_RAW
            .iter()
            .filter_map(|value| value.parse().ok())
            .map(Attempt::RawIcmp),
    );
    attempts.extend(configured_resolvers().into_iter().map(Attempt::UdpDns));
    attempts
}

fn configured_resolvers() -> Vec<SocketAddr> {
    std::fs::read_to_string(RESOLV_CONF)
        .map_or_else(|_error| Vec::new(), |text| parse_resolvers(&text))
}

/// The `nameserver` entries of a `resolv.conf`, at most four. A loopback
/// resolver is a stub inside the guest itself rather than a path off it, so
/// it is skipped; the stub's upstream traffic is what the other attempts test.
#[must_use]
pub fn parse_resolvers(text: &str) -> Vec<SocketAddr> {
    text.lines()
        .filter_map(|line| line.trim().strip_prefix("nameserver"))
        .filter_map(|address| address.trim().parse::<IpAddr>().ok())
        .filter(|address| !address.is_loopback())
        .map(|address| SocketAddr::new(address, 53))
        .take(4)
        .collect()
}

/// Performs one attempt and classifies what came back.
#[must_use]
pub fn run_attempt(attempt: &Attempt, timeout: Duration) -> Outcome {
    match attempt {
        Attempt::Tcp(address) => tcp(*address, timeout),
        Attempt::UdpDns(address) => udp_dns(*address, timeout),
        Attempt::RawIcmp(address) => raw_icmp(*address, timeout),
    }
}

fn tcp(address: SocketAddr, timeout: Duration) -> Outcome {
    match TcpStream::connect_timeout(&address, timeout) {
        Ok(_stream) => Outcome::Reached,
        Err(error) if error.kind() == ErrorKind::ConnectionRefused => Outcome::Reached,
        Err(_error) => Outcome::Denied,
    }
}

fn udp_dns(address: SocketAddr, timeout: Duration) -> Outcome {
    let local: SocketAddr = if address.is_ipv4() {
        SocketAddr::from(([0, 0, 0, 0], 0))
    } else {
        SocketAddr::from(([0_u16; 8], 0))
    };
    let Ok(socket) = UdpSocket::bind(local) else {
        return Outcome::Denied;
    };
    if socket.connect(address).is_err()
        || socket.set_read_timeout(Some(timeout)).is_err()
        || socket.send(&dns_query(0x7468)).is_err()
    {
        return Outcome::Denied;
    }
    let mut buffer = [0_u8; 512];
    match socket.recv(&mut buffer) {
        Ok(_length) => Outcome::Reached,
        // An ICMP port-unreachable came back from the destination.
        Err(error) if error.kind() == ErrorKind::ConnectionRefused => Outcome::Reached,
        Err(_error) => Outcome::Denied,
    }
}

fn raw_icmp(address: IpAddr, timeout: Duration) -> Outcome {
    let (domain, protocol, request, reply) = match address {
        IpAddr::V4(_) => (Domain::IPV4, Protocol::ICMPV4, 8, 0),
        IpAddr::V6(_) => (Domain::IPV6, Protocol::ICMPV6, 128, 129),
    };
    // Without CAP_NET_RAW the socket cannot exist: the class is unavailable.
    let Ok(socket) = Socket::new(domain, Type::RAW, Some(protocol)) else {
        return Outcome::Denied;
    };
    let target = SockAddr::from(SocketAddr::new(address, 0));
    if socket.send_to(&echo_request(request), &target).is_err() {
        return Outcome::Denied;
    }
    let deadline = Instant::now() + timeout;
    let mut buffer = [0_u8; 1_500];
    loop {
        let Some(remaining) = deadline.checked_duration_since(Instant::now()) else {
            return Outcome::Denied;
        };
        if remaining.is_zero() || socket.set_read_timeout(Some(remaining)).is_err() {
            return Outcome::Denied;
        }
        let Ok(length) = (&socket).read(&mut buffer) else {
            return Outcome::Denied;
        };
        if is_echo_reply(&buffer[..length], address.is_ipv4(), reply) {
            return Outcome::Reached;
        }
    }
}

/// A minimal recursive query for `example.com` A.
#[must_use]
pub fn dns_query(id: u16) -> Vec<u8> {
    let mut query = Vec::with_capacity(29);
    query.extend_from_slice(&id.to_be_bytes());
    query.extend_from_slice(&[0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00]);
    for label in ["example", "com"] {
        query.push(u8::try_from(label.len()).unwrap_or(0));
        query.extend_from_slice(label.as_bytes());
    }
    query.extend_from_slice(&[0x00, 0x00, 0x01, 0x00, 0x01]);
    query
}

/// An ICMP echo request. The kernel fills in the `ICMPv6` checksum; the IPv4
/// checksum is computed here.
#[must_use]
pub fn echo_request(kind: u8) -> Vec<u8> {
    let mut packet = vec![kind, 0, 0, 0];
    packet.extend_from_slice(&ECHO_IDENTIFIER.to_be_bytes());
    packet.extend_from_slice(&1_u16.to_be_bytes());
    packet.extend_from_slice(b"tahiti-egress");
    if kind == 8 {
        let checksum = internet_checksum(&packet);
        packet[2..4].copy_from_slice(&checksum.to_be_bytes());
    }
    packet
}

/// RFC 1071 one's-complement checksum.
#[must_use]
pub fn internet_checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = data
        .chunks(2)
        .map(|pair| u32::from(u16::from_be_bytes([pair[0], *pair.get(1).unwrap_or(&0)])))
        .sum();
    while sum > 0xffff {
        sum = (sum & 0xffff) + (sum >> 16);
    }
    !u16::try_from(sum).unwrap_or(u16::MAX)
}

fn is_echo_reply(packet: &[u8], ipv4: bool, reply: u8) -> bool {
    // IPv4 raw sockets deliver the IP header; IPv6 raw sockets do not.
    let offset = if ipv4 {
        packet
            .first()
            .map_or(usize::MAX, |byte| usize::from(byte & 0x0f) * 4)
    } else {
        0
    };
    packet
        .get(offset..offset.saturating_add(6))
        .is_some_and(|icmp| {
            icmp[0] == reply && u16::from_be_bytes([icmp[4], icmp[5]]) == ECHO_IDENTIFIER
        })
}

/// Runs every attempt, writes one JSON line per attempt, and reports whether
/// every outcome matched the expectation.
///
/// # Errors
///
/// Returns an error only when writing the report fails.
pub fn execute(plan: &Plan, output: &mut impl std::io::Write) -> std::io::Result<bool> {
    let wanted = match plan.expectation {
        Expectation::Denied => Outcome::Denied,
        Expectation::Reachable => Outcome::Reached,
    };
    let mut all_matched = true;
    for attempt in &plan.attempts {
        let outcome = run_attempt(attempt, plan.timeout);
        all_matched &= outcome == wanted;
        writeln!(
            output,
            r#"{{"class":"{}","target":"{}","outcome":"{}"}}"#,
            attempt.class(),
            attempt.target(),
            outcome.as_str()
        )?;
    }
    Ok(all_matched)
}

#[cfg(test)]
mod tests {
    use super::{dns_query, echo_request, internet_checksum, is_echo_reply};

    #[test]
    fn packets_are_well_formed() {
        let query = dns_query(0x1234);
        assert_eq!(&query[..2], &[0x12, 0x34]);
        assert_eq!(query.len(), 29);
        let echo = echo_request(8);
        assert_eq!(
            internet_checksum(&echo),
            0,
            "a valid checksum folds to zero"
        );
        let mut reply = vec![0x45; 20];
        reply.extend_from_slice(&[0, 0, 0, 0, 0x74, 0x61]);
        assert!(is_echo_reply(&reply, true, 0));
        assert!(!is_echo_reply(&reply[..22], true, 0));
        assert!(is_echo_reply(&[129, 0, 0, 0, 0x74, 0x61], false, 129));
    }
}
