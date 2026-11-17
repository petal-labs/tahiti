use crate::{Destination, DestinationHost, RedirectDenial};

/// Longest `Location` value the proxy evaluates.
pub const MAX_LOCATION_BYTES: usize = 2_048;
const HTTPS_PORT: u16 = 443;

/// Where a redirect points, before destination policy.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) enum LocationTarget {
    /// A relative reference: the same, already-approved destination.
    SameOrigin,
    /// An absolute or network-path `https` reference to another authority.
    Remote(Destination),
}

/// Classifies a `Location` header without resolving anything.
///
/// Only `https` targets are acceptable. Plain `http` is a downgrade, and every
/// other scheme (`ftp`, `javascript`, `data`, …) is unsupported. Userinfo
/// (`user:pass@`), IP-literal hosts, backslashes, and anything that is not
/// visible ASCII are refused before the target reaches policy.
pub(crate) fn classify_location(value: &[u8]) -> Result<LocationTarget, RedirectDenial> {
    if value.is_empty()
        || value.len() > MAX_LOCATION_BYTES
        || !value.iter().all(|byte| (0x21..=0x7e).contains(byte))
        || value.contains(&b'\\')
    {
        return Err(RedirectDenial::Malformed);
    }
    let value = std::str::from_utf8(value).map_err(|_error| RedirectDenial::Malformed)?;
    if let Some(rest) = value.strip_prefix("//") {
        return remote(rest);
    }
    match scheme(value) {
        None => Ok(LocationTarget::SameOrigin),
        Some((scheme, rest)) => match scheme.to_ascii_lowercase().as_str() {
            "https" => rest
                .strip_prefix("//")
                .ok_or(RedirectDenial::Malformed)
                .and_then(remote),
            "http" => Err(RedirectDenial::Downgrade),
            _ => Err(RedirectDenial::UnsupportedScheme),
        },
    }
}

/// Splits `scheme:rest` when the value starts with an RFC 3986 scheme.
fn scheme(value: &str) -> Option<(&str, &str)> {
    let (scheme, rest) = value.split_once(':')?;
    let mut bytes = scheme.bytes();
    let valid = bytes.next().is_some_and(|byte| byte.is_ascii_alphabetic())
        && bytes.all(|byte| byte.is_ascii_alphanumeric() || b"+.-".contains(&byte));
    (valid && !scheme.contains('/')).then_some((scheme, rest))
}

/// Parses the authority of an `https` reference: everything before the path,
/// query, or fragment.
fn remote(rest: &str) -> Result<LocationTarget, RedirectDenial> {
    let end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..end];
    if authority.contains('@') {
        return Err(RedirectDenial::Credentials);
    }
    if authority.starts_with('[') {
        return Err(RedirectDenial::IpLiteral);
    }
    let with_port = if authority.contains(':') {
        authority.to_owned()
    } else {
        format!("{authority}:{HTTPS_PORT}")
    };
    if let Some((host, _port)) = with_port.rsplit_once(':')
        && host.parse::<std::net::Ipv4Addr>().is_ok()
    {
        return Err(RedirectDenial::IpLiteral);
    }
    let destination = Destination::parse(&with_port).map_err(|_error| RedirectDenial::Malformed)?;
    match destination.host() {
        DestinationHost::Name(_) => Ok(LocationTarget::Remote(destination)),
        DestinationHost::Ip(_) => Err(RedirectDenial::IpLiteral),
    }
}

#[cfg(test)]
mod tests {
    use super::{LocationTarget, classify_location};
    use crate::RedirectDenial;

    fn classify(value: &str) -> Result<String, RedirectDenial> {
        classify_location(value.as_bytes()).map(|target| match target {
            LocationTarget::SameOrigin => "same-origin".to_owned(),
            LocationTarget::Remote(destination) => destination.to_string(),
        })
    }

    #[test]
    fn only_https_names_and_relative_references_pass() {
        for (location, expected) in [
            ("https://mirror.example.com/ok", "mirror.example.com:443"),
            (
                "HTTPS://Mirror.Example.com:8443/a?b#c",
                "mirror.example.com:8443",
            ),
            ("//mirror.example.com/ok", "mirror.example.com:443"),
            ("https://mirror.example.com", "mirror.example.com:443"),
            ("https://mirror.example.com?q=1", "mirror.example.com:443"),
            ("/ok", "same-origin"),
            ("ok", "same-origin"),
            ("../ok?x=a:b", "same-origin"),
            ("?page=2", "same-origin"),
        ] {
            assert_eq!(classify(location).as_deref(), Ok(expected), "{location}");
        }
    }

    #[test]
    fn unsafe_locations_are_classified() {
        for (location, reason) in [
            ("http://mirror.example.com/", RedirectDenial::Downgrade),
            (
                "ftp://mirror.example.com/",
                RedirectDenial::UnsupportedScheme,
            ),
            ("javascript:alert(1)", RedirectDenial::UnsupportedScheme),
            ("data:text/html,x", RedirectDenial::UnsupportedScheme),
            ("file:///etc/passwd", RedirectDenial::UnsupportedScheme),
            (
                "ws://mirror.example.com/",
                RedirectDenial::UnsupportedScheme,
            ),
            (
                "https://user:pw@mirror.example.com/",
                RedirectDenial::Credentials,
            ),
            ("//user@mirror.example.com/", RedirectDenial::Credentials),
            ("https://169.254.169.254/", RedirectDenial::IpLiteral),
            ("https://10.0.0.1:8443/", RedirectDenial::IpLiteral),
            ("https://[::1]/", RedirectDenial::IpLiteral),
            ("https://[::ffff:10.0.0.1]/", RedirectDenial::IpLiteral),
            ("https://2130706433/", RedirectDenial::Malformed),
            ("https://0x7f000001/", RedirectDenial::Malformed),
            ("https://localhost/", RedirectDenial::Malformed),
            ("https:\\\\evil.example.net/", RedirectDenial::Malformed),
            ("https:evil.example.net/", RedirectDenial::Malformed),
            ("https://mirror.example.com:0/", RedirectDenial::Malformed),
            ("https://evil.example.net /", RedirectDenial::Malformed),
            ("", RedirectDenial::Malformed),
        ] {
            assert_eq!(classify(location), Err(reason), "{location}");
        }
        let long = format!("https://mirror.example.com/{}", "a".repeat(2_048));
        assert_eq!(classify(&long), Err(RedirectDenial::Malformed));
        assert_eq!(
            classify_location(b"https://mirror.example.com/\xff"),
            Err(RedirectDenial::Malformed)
        );
    }
}
