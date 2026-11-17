use std::{error::Error, fmt, future::Future, net::IpAddr, pin::Pin};

/// Resolution completes with every address, in resolver order.
pub type ResolveFuture<'a> =
    Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, ResolveError>> + Send + 'a>>;

/// Resolves names on the proxy, never in the guest.
pub trait Resolver: Send + Sync {
    fn resolve<'a>(&'a self, name: &'a str) -> ResolveFuture<'a>;
}

/// The name did not resolve. It carries no detail from the resolver.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ResolveError;

impl fmt::Display for ResolveError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("name did not resolve")
    }
}

impl Error for ResolveError {}

/// The proxy host's system resolver, which the guest cannot influence.
#[derive(Clone, Copy, Debug, Default)]
pub struct SystemResolver;

impl Resolver for SystemResolver {
    fn resolve<'a>(&'a self, name: &'a str) -> ResolveFuture<'a> {
        Box::pin(async move {
            let addresses = tokio::net::lookup_host((name, 0))
                .await
                .map_err(|_error| ResolveError)?;
            let mut unique: Vec<IpAddr> = Vec::new();
            for address in addresses {
                if !unique.contains(&address.ip()) {
                    unique.push(address.ip());
                }
            }
            Ok(unique)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::{Resolver, SystemResolver};

    #[tokio::test]
    async fn system_resolver_answers_from_the_proxy_host() {
        let addresses = SystemResolver
            .resolve("localhost")
            .await
            .expect("localhost");
        assert_ne!(addresses, Vec::<std::net::IpAddr>::new());
        assert!(addresses.iter().all(std::net::IpAddr::is_loopback));
    }
}
