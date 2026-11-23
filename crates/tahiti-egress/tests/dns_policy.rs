use std::{
    collections::HashMap,
    net::{IpAddr, SocketAddr},
    sync::{
        Arc, Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use tahiti_egress::{
    AllowRule, DenyReason, Destination, DestinationPolicy, EgressSubject, PolicyDecision,
    PolicyVerdict, ResolveError, ResolveFuture, Resolver, ResolvingPolicy,
};

const PUBLIC_V4: &str = "93.184.215.14";
const PUBLIC_V6: &str = "2606:2800:21f:cb07:6820:80da:af6b:8b2c";

/// Answers from a fixed table and counts lookups.
#[derive(Default)]
struct StaticResolver {
    answers: HashMap<String, Result<Vec<IpAddr>, ResolveError>>,
    lookups: AtomicUsize,
}

impl StaticResolver {
    fn with(mut self, name: &str, addresses: &[&str]) -> Self {
        self.answers.insert(
            name.to_owned(),
            Ok(addresses
                .iter()
                .map(|address| address.parse().expect("ip"))
                .collect()),
        );
        self
    }

    fn failing(mut self, name: &str) -> Self {
        self.answers.insert(name.to_owned(), Err(ResolveError));
        self
    }

    fn lookups(&self) -> usize {
        self.lookups.load(Ordering::SeqCst)
    }
}

impl Resolver for StaticResolver {
    fn resolve<'a>(&'a self, name: &'a str) -> ResolveFuture<'a> {
        self.lookups.fetch_add(1, Ordering::SeqCst);
        let answer = self.answers.get(name).cloned().unwrap_or(Err(ResolveError));
        Box::pin(async move { answer })
    }
}

/// Returns each queued answer once, in order: a rebinding name server.
struct RebindingResolver {
    answers: Mutex<Vec<Vec<IpAddr>>>,
}

impl Resolver for RebindingResolver {
    fn resolve<'a>(&'a self, _name: &'a str) -> ResolveFuture<'a> {
        let answer = self.answers.lock().expect("lock").remove(0);
        Box::pin(async move { Ok(answer) })
    }
}

struct SlowResolver;

impl Resolver for SlowResolver {
    fn resolve<'a>(&'a self, _name: &'a str) -> ResolveFuture<'a> {
        Box::pin(async {
            tokio::time::sleep(Duration::from_secs(30)).await;
            Ok(vec![PUBLIC_V4.parse().expect("ip")])
        })
    }
}

fn subject(workspace: &str) -> EgressSubject {
    EgressSubject::new("tenant-a", workspace, "run-a", "sandbox-1", "lease-1")
}

fn rules() -> Vec<AllowRule> {
    vec![
        AllowRule::new("mirror.example.com", &[443]).expect("rule"),
        AllowRule::new("v6.example.com", &[443]).expect("rule"),
        AllowRule::new("*.pkg.example.org", &[80, 443])
            .expect("rule")
            .for_workspace("tenant-a", "workspace-a")
            .expect("scope"),
        AllowRule::new("unsafe.example.com", &[443]).expect("rule"),
        AllowRule::new("broken.example.com", &[443]).expect("rule"),
    ]
}

async fn decide(policy: &ResolvingPolicy, workspace: &str, destination: &str) -> PolicyVerdict {
    policy
        .decide(
            &subject(workspace),
            &Destination::parse(destination).expect("destination"),
        )
        .await
}

fn denied(verdict: &PolicyVerdict) -> Option<DenyReason> {
    match verdict.decision() {
        PolicyDecision::Deny(reason) => Some(reason),
        PolicyDecision::Allow(_) => None,
    }
}

fn ips(values: &[&str]) -> Vec<IpAddr> {
    values
        .iter()
        .map(|value| value.parse().expect("ip"))
        .collect()
}

#[tokio::test]
async fn allowed_public_names_pin_the_first_public_address_on_both_families() {
    let resolver = Arc::new(
        StaticResolver::default()
            .with("mirror.example.com", &[PUBLIC_V4, "93.184.215.15"])
            .with("v6.example.com", &[PUBLIC_V6])
            .with("a.pkg.example.org", &[PUBLIC_V4]),
    );
    let policy = ResolvingPolicy::new(rules(), resolver.clone()).expect("policy");

    let verdict = decide(&policy, "workspace-a", "mirror.example.com:443").await;
    let pinned: SocketAddr = format!("{PUBLIC_V4}:443").parse().expect("addr");
    assert_eq!(verdict.decision(), PolicyDecision::Allow(pinned));
    assert_eq!(verdict.resolved(), ips(&[PUBLIC_V4, "93.184.215.15"]));

    let verdict = decide(&policy, "workspace-a", "v6.example.com:443").await;
    let pinned: SocketAddr = format!("[{PUBLIC_V6}]:443").parse().expect("addr");
    assert_eq!(verdict.decision(), PolicyDecision::Allow(pinned));

    let verdict = decide(&policy, "workspace-a", "a.pkg.example.org:80").await;
    assert!(matches!(verdict.decision(), PolicyDecision::Allow(_)));
    assert_eq!(resolver.lookups(), 3, "exactly one resolution per request");

    // Deterministic: the same inputs produce the same verdict.
    assert_eq!(
        decide(&policy, "workspace-a", "mirror.example.com:443").await,
        decide(&policy, "workspace-a", "mirror.example.com:443").await
    );
}

#[tokio::test]
async fn names_outside_the_allowlist_are_never_resolved() {
    let resolver = Arc::new(StaticResolver::default().with("evil.example.net", &[PUBLIC_V4]));
    let policy = ResolvingPolicy::new(rules(), resolver.clone()).expect("policy");
    for (workspace, destination) in [
        ("workspace-a", "evil.example.net:443"),
        ("workspace-a", "mirror.example.com:80"),
        ("workspace-a", "pkg.example.org:443"),
        ("workspace-a", "evilpkg.example.org:443"),
        ("workspace-a", "a.pkg.example.org.evil.net:443"),
        ("workspace-b", "a.pkg.example.org:443"),
        ("workspace-a", "MIRROR.example.com.evil:443"),
    ] {
        let verdict = decide(&policy, workspace, destination).await;
        assert_eq!(
            denied(&verdict),
            Some(DenyReason::NotAllowed),
            "{workspace} {destination}"
        );
        assert_eq!(verdict.resolved(), &[] as &[IpAddr]);
    }
    assert_eq!(
        resolver.lookups(),
        0,
        "unauthorized names never reach a resolver"
    );

    let case = decide(&policy, "workspace-a", "MIRROR.Example.COM:443").await;
    assert_ne!(
        denied(&case),
        Some(DenyReason::NotAllowed),
        "names compare case-insensitively"
    );
}

#[tokio::test]
async fn ip_literals_are_always_denied_without_resolution() {
    let resolver = Arc::new(StaticResolver::default());
    let policy = ResolvingPolicy::new(rules(), resolver.clone()).expect("policy");
    for destination in [
        format!("{PUBLIC_V4}:443"),
        format!("[{PUBLIC_V6}]:443"),
        "[::ffff:10.0.0.1]:443".to_owned(),
        "[::ffff:93.184.215.14]:443".to_owned(),
        "169.254.169.254:80".to_owned(),
    ] {
        let verdict = decide(&policy, "workspace-a", &destination).await;
        assert_eq!(
            denied(&verdict),
            Some(DenyReason::IpLiteral),
            "{destination}"
        );
    }
    assert_eq!(resolver.lookups(), 0);
}

#[test]
fn numeric_and_obfuscated_names_never_parse() {
    for destination in [
        "2130706433:80",
        "0x7f000001:80",
        "0x7f.0.0.1:80",
        "0177.0.0.1:80",
        "017700000001:80",
        "127.1:80",
        "127.0.0.1.:80",
        "1.2.3.4.5:80",
        "localhost:80",
        "metadata:80",
        "example.123:443",
        "mirror.example.com.:443",
    ] {
        assert!(Destination::parse(destination).is_err(), "{destination}");
    }
    for destination in [
        "mirror.example.com:443",
        "xn--bcher-kva.example:443",
        "a-b.co:1",
    ] {
        assert!(Destination::parse(destination).is_ok(), "{destination}");
    }
}

#[tokio::test]
async fn any_unsafe_address_in_an_answer_denies_the_request() {
    let unsafe_addresses = [
        "127.0.0.1",
        "10.1.2.3",
        "172.16.0.1",
        "192.168.1.1",
        "100.64.0.1",
        "100.100.100.200",
        "169.254.169.254",
        "169.254.1.1",
        "0.0.0.0",
        "192.0.0.192",
        "198.18.0.1",
        "224.0.0.1",
        "255.255.255.255",
        "::1",
        "::",
        "fe80::1",
        "fd00:ec2::254",
        "fc00::1",
        "::ffff:127.0.0.1",
        "::ffff:169.254.169.254",
        "64:ff9b::a9fe:a9fe",
        "2002:a9fe:a9fe::1",
        "2001::1",
        "ff02::1",
        "2001:db8::1",
    ];
    for address in unsafe_addresses {
        for answer in [
            vec![address],
            vec![PUBLIC_V4, address],
            vec![address, PUBLIC_V6],
        ] {
            let resolver = Arc::new(StaticResolver::default().with("unsafe.example.com", &answer));
            let policy = ResolvingPolicy::new(rules(), resolver).expect("policy");
            let verdict = decide(&policy, "workspace-a", "unsafe.example.com:443").await;
            assert_eq!(
                denied(&verdict),
                Some(DenyReason::UnsafeAddress),
                "{answer:?}"
            );
            assert_eq!(verdict.resolved(), ips(&answer), "the answer is audited");
        }
    }
}

#[tokio::test]
async fn dns_rebinding_cannot_turn_an_allowed_name_internal() {
    let resolver = Arc::new(RebindingResolver {
        answers: Mutex::new(vec![
            ips(&[PUBLIC_V4]),
            ips(&["127.0.0.1"]),
            ips(&["10.0.0.5"]),
        ]),
    });
    let policy = ResolvingPolicy::new(rules(), resolver).expect("policy");
    let first = decide(&policy, "workspace-a", "mirror.example.com:443").await;
    let pinned: SocketAddr = format!("{PUBLIC_V4}:443").parse().expect("addr");
    assert_eq!(first.decision(), PolicyDecision::Allow(pinned));
    for _rebound in 0..2 {
        let verdict = decide(&policy, "workspace-a", "mirror.example.com:443").await;
        assert_eq!(denied(&verdict), Some(DenyReason::UnsafeAddress));
    }
}

#[tokio::test]
async fn resolution_failures_fail_closed() {
    let oversized: Vec<String> = (0..40).map(|index| format!("93.184.216.{index}")).collect();
    let oversized: Vec<&str> = oversized.iter().map(String::as_str).collect();
    for (resolver, label) in [
        (
            Arc::new(StaticResolver::default().failing("broken.example.com")) as Arc<dyn Resolver>,
            "error",
        ),
        (
            Arc::new(StaticResolver::default().with("broken.example.com", &[])),
            "empty",
        ),
        (
            Arc::new(StaticResolver::default().with("broken.example.com", &oversized)),
            "oversized",
        ),
        (Arc::new(SlowResolver), "timeout"),
    ] {
        let policy = ResolvingPolicy::new(rules(), resolver)
            .expect("policy")
            .with_timeout(Duration::from_millis(200));
        let verdict = decide(&policy, "workspace-a", "broken.example.com:443").await;
        assert_eq!(
            denied(&verdict),
            Some(DenyReason::ResolutionFailed),
            "{label}"
        );
    }
}

#[test]
fn rules_are_validated_and_bounded() {
    for (pattern, ports) in [
        ("", &[443][..]),
        ("*.", &[443]),
        ("*", &[443]),
        ("a.*.example.com", &[443]),
        ("10.0.0.1", &[443]),
        ("2130706433", &[443]),
        ("mirror.example.com", &[]),
        ("mirror.example.com", &[0]),
        ("localhost", &[443]),
    ] {
        assert!(
            AllowRule::new(pattern, ports).is_err(),
            "{pattern} {ports:?}"
        );
    }
    let many_ports: Vec<u16> = (1..=17).collect();
    assert!(AllowRule::new("mirror.example.com", &many_ports).is_err());
    let many_rules: Vec<AllowRule> = (0..257)
        .map(|index| AllowRule::new(&format!("h{index}.example.com"), &[443]).expect("rule"))
        .collect();
    assert!(ResolvingPolicy::new(many_rules, Arc::new(StaticResolver::default())).is_err());
}

#[tokio::test]
async fn a_run_scoped_rule_admits_only_that_run() {
    let resolver = StaticResolver::default().with("api.example.com", &[PUBLIC_V4]);
    let policy = ResolvingPolicy::new(
        vec![
            AllowRule::new("api.example.com", &[443])
                .expect("rule")
                .for_run("tenant-a", "workspace-a", "run-a")
                .expect("scope"),
        ],
        Arc::new(resolver),
    )
    .expect("policy");
    let destination = Destination::parse("api.example.com:443").expect("destination");
    let decide = |tenant: &'static str, workspace: &'static str, run: &'static str| {
        let subject = EgressSubject::new(tenant, workspace, run, "sandbox-1", "lease-1");
        let policy = &policy;
        let destination = &destination;
        async move { policy.decide(&subject, destination).await.decision() }
    };
    assert!(matches!(
        decide("tenant-a", "workspace-a", "run-a").await,
        PolicyDecision::Allow(_)
    ));
    for (tenant, workspace, run) in [
        ("tenant-a", "workspace-a", "run-b"),
        ("tenant-a", "workspace-b", "run-a"),
        ("tenant-b", "workspace-a", "run-a"),
    ] {
        assert_eq!(
            decide(tenant, workspace, run).await,
            PolicyDecision::Deny(DenyReason::NotAllowed),
            "{tenant}/{workspace}/{run}"
        );
    }
    assert!(
        AllowRule::new("api.example.com", &[443])
            .expect("rule")
            .for_run("tenant-a", "workspace-a", "")
            .is_err()
    );
}
