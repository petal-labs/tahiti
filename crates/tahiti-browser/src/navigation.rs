use std::fmt;

use tahiti_egress::{Destination, DestinationHost};

use crate::BrowserError;

pub const MAX_NAVIGATION_URL_BYTES: usize = 2_048;
const HTTPS: &str = "https://";
const HTTPS_PORT: &str = "443";

/// A typed, broker-validated top-level navigation target.
///
/// Only `https` URLs on port 443 whose host is a public-looking DNS name are
/// accepted: no userinfo, IP literals, numeric spellings, single-label or
/// trailing-dot names, backslashes, whitespace, or control characters. The
/// egress proxy still decides whether the name may be reached at all.
#[derive(Clone, Eq, PartialEq)]
pub struct NavigationUrl {
    url: String,
    origin: String,
}

impl NavigationUrl {
    /// Parses and normalizes a navigation URL.
    ///
    /// # Errors
    ///
    /// Returns `invalid_request` for any URL outside the accepted form.
    pub fn parse(value: &str) -> Result<Self, BrowserError> {
        parse(value).ok_or_else(BrowserError::invalid_request)
    }

    /// The normalized URL, with a lowercase host and no default port.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.url
    }

    /// `https://host`, the unit of the broker's top-level navigation scope.
    #[must_use]
    pub fn origin(&self) -> &str {
        &self.origin
    }
}

impl fmt::Debug for NavigationUrl {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("NavigationUrl { redacted: true }")
    }
}

fn parse(value: &str) -> Option<NavigationUrl> {
    if value.is_empty()
        || value.len() > MAX_NAVIGATION_URL_BYTES
        || !value
            .bytes()
            .all(|byte| byte.is_ascii_graphic() && byte != b'\\')
    {
        return None;
    }
    let scheme = value.get(..HTTPS.len())?;
    if !scheme.eq_ignore_ascii_case(HTTPS) {
        return None;
    }
    let rest = &value[HTTPS.len()..];
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let (authority, tail) = rest.split_at(authority_end);
    if authority.contains('@') || authority.starts_with('[') {
        return None;
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((host, port)) => (host, port),
        None => (authority, HTTPS_PORT),
    };
    if port != HTTPS_PORT {
        return None;
    }
    let host = host.to_ascii_lowercase();
    if !public_dns_name(&host) {
        return None;
    }
    let origin = format!("{HTTPS}{host}");
    Some(NavigationUrl {
        url: format!("{origin}{tail}"),
        origin,
    })
}

/// A DNS name the egress proxy could allow: at least two labels and a real
/// top-level label, never an address or numeric spelling.
fn public_dns_name(host: &str) -> bool {
    let named = matches!(
        Destination::parse(&format!("{host}:{HTTPS_PORT}"))
            .map(|destination| destination.host().clone()),
        Ok(DestinationHost::Name(_))
    );
    let mut labels = host.split('.');
    let top = labels.next_back().unwrap_or_default();
    named
        && labels.next().is_some()
        && (top.starts_with("xn--")
            || (top.len() >= 2 && top.bytes().all(|byte| byte.is_ascii_alphabetic())))
}

/// The same-origin scope for main-frame documents of one navigation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub(crate) struct NavigationPolicy {
    origin: String,
}

impl NavigationPolicy {
    pub(crate) fn new(url: &NavigationUrl) -> Self {
        Self {
            origin: url.origin().to_owned(),
        }
    }

    /// Whether a main-frame document request for `url` stays in scope.
    pub(crate) fn permits(&self, url: &str) -> bool {
        parse(url).is_some_and(|candidate| candidate.origin == self.origin)
    }
}

/// Removes userinfo, query, and fragment from a browser-reported URL so
/// tokens in them never reach the caller.
pub(crate) fn sanitize_page_url(url: &str) -> String {
    let end = url.find(['?', '#']).unwrap_or(url.len());
    let url = &url[..end];
    let Some((scheme, rest)) = url.split_once("://") else {
        return url.to_owned();
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let (authority, path) = rest.split_at(authority_end);
    let authority = authority
        .rsplit_once('@')
        .map_or(authority, |(_userinfo, host)| host);
    format!("{scheme}://{authority}{path}")
}

#[cfg(test)]
mod tests {
    use super::{NavigationPolicy, NavigationUrl, sanitize_page_url};

    #[test]
    fn same_origin_policy_follows_the_navigated_origin() {
        let policy = NavigationPolicy::new(
            &NavigationUrl::parse("https://forms.example.com/form").expect("url"),
        );
        assert!(policy.permits("https://forms.example.com/submit"));
        assert!(policy.permits("https://FORMS.example.com:443/x?y=1"));
        for other in [
            "https://other.example.com/",
            "https://login.forms.example.com/",
            "http://forms.example.com/",
            "https://forms.example.com:8443/",
            "https://forms.example.com@evil.example.net/",
            "data:text/html,x",
            "chrome-error://chromewebdata/",
        ] {
            assert!(!policy.permits(other), "{other}");
        }
    }

    #[test]
    fn page_urls_never_carry_credentials_queries_or_fragments() {
        assert_eq!(
            sanitize_page_url("https://user:pw@forms.example.com/cb?code=secret#t"),
            "https://forms.example.com/cb"
        );
        assert_eq!(sanitize_page_url("about:blank"), "about:blank");
        assert_eq!(
            sanitize_page_url("chrome-error://chromewebdata/"),
            "chrome-error://chromewebdata/"
        );
    }
}
