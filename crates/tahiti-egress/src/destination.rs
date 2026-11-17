use std::{
    fmt,
    net::{IpAddr, Ipv6Addr},
};

/// Longest DNS name a destination may carry.
const MAX_NAME_BYTES: usize = 253;

/// A `CONNECT` target exactly as the guest requested it. Names are kept
/// unresolved: resolution and pinning belong to the destination policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum DestinationHost {
    Ip(IpAddr),
    Name(String),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Destination {
    host: DestinationHost,
    port: u16,
}

/// A destination that is not a valid `host:port` authority.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct InvalidDestination;

impl Destination {
    /// Parses an authority-form target: `host:port`, where host is an IPv4
    /// address, a bracketed IPv6 address, or a DNS name of letter-digit-hyphen
    /// labels.
    ///
    /// # Errors
    ///
    /// Rejects anything else, including port 0 and empty labels.
    pub fn parse(authority: &str) -> Result<Self, InvalidDestination> {
        let (host, port) = if let Some(rest) = authority.strip_prefix('[') {
            let (address, port) = rest.split_once("]:").ok_or(InvalidDestination)?;
            let address: Ipv6Addr = address.parse().map_err(|_error| InvalidDestination)?;
            (DestinationHost::Ip(IpAddr::V6(address)), port)
        } else {
            let (host, port) = authority.rsplit_once(':').ok_or(InvalidDestination)?;
            let host = match host.parse::<std::net::Ipv4Addr>() {
                Ok(address) => DestinationHost::Ip(IpAddr::V4(address)),
                Err(_) if is_dns_name(host) => DestinationHost::Name(host.to_ascii_lowercase()),
                Err(_) => return Err(InvalidDestination),
            };
            (host, port)
        };
        let valid_digits = !port.is_empty() && port.bytes().all(|byte| byte.is_ascii_digit());
        let port = port
            .parse::<u16>()
            .ok()
            .filter(|port| valid_digits && *port != 0)
            .ok_or(InvalidDestination)?;
        Ok(Self { host, port })
    }

    #[must_use]
    pub const fn host(&self) -> &DestinationHost {
        &self.host
    }

    #[must_use]
    pub const fn port(&self) -> u16 {
        self.port
    }
}

impl fmt::Display for Destination {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.host {
            DestinationHost::Ip(IpAddr::V6(address)) => {
                write!(formatter, "[{address}]:{}", self.port)
            }
            DestinationHost::Ip(IpAddr::V4(address)) => {
                write!(formatter, "{address}:{}", self.port)
            }
            DestinationHost::Name(name) => write!(formatter, "{name}:{}", self.port),
        }
    }
}

/// A multi-label name whose last label is a real top-level domain: letters
/// only, or an IDNA `xn--` label. That rules out every numeric spelling a
/// resolver could read as an address (`2130706433`, `0x7f000001`,
/// `0177.0.0.1`, `127.1`), single-label names such as `localhost`, and a
/// trailing dot.
fn is_dns_name(name: &str) -> bool {
    let Some((_rest, tld)) = name.rsplit_once('.') else {
        return false;
    };
    let real_tld = tld.len() >= 2
        && (tld.bytes().all(|byte| byte.is_ascii_alphabetic())
            || tld.to_ascii_lowercase().starts_with("xn--"));
    real_tld
        && name.len() <= MAX_NAME_BYTES
        && name.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}
