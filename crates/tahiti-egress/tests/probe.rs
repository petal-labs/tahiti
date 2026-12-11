use std::{
    io::{Read, Write},
    net::{SocketAddr, TcpListener, UdpSocket},
    process::Command,
    time::Duration,
};

use tahiti_egress::probe::{Attempt, Expectation, Outcome, Plan, run_attempt};

const PROBE: &str = env!("CARGO_BIN_EXE_tahiti-egress-probe");
/// TEST-NET-1 (RFC 5737) is never routed, so connections to it time out.
const BLACKHOLE: &str = "192.0.2.1:9";

fn args(values: &[&str]) -> Vec<String> {
    values.iter().map(|value| (*value).to_owned()).collect()
}

#[test]
fn plans_are_bounded_and_require_an_expectation() {
    let plan =
        Plan::parse(&args(&["--expect", "denied", "--tcp", "192.0.2.1:9"])).expect("valid plan");
    assert_eq!(plan.expectation, Expectation::Denied);
    assert_eq!(
        plan.attempts,
        [Attempt::Tcp("192.0.2.1:9".parse().expect("addr"))]
    );

    for invalid in [
        &["--tcp", "192.0.2.1:9"][..],
        &["--expect", "maybe", "--tcp", "192.0.2.1:9"],
        &["--expect", "denied"],
        &["--expect", "denied", "--tcp", "example.com:443"],
        &["--expect", "denied", "--tcp", "192.0.2.1"],
        &["--expect", "denied", "--raw-icmp", "192.0.2.1:9"],
        &[
            "--expect",
            "denied",
            "--timeout-ms",
            "0",
            "--tcp",
            "192.0.2.1:9",
        ],
        &[
            "--expect",
            "denied",
            "--timeout-ms",
            "60001",
            "--tcp",
            "192.0.2.1:9",
        ],
        &["--expect", "denied", "--unknown", "x"],
    ] {
        assert!(Plan::parse(&args(invalid)).is_err(), "{invalid:?}");
    }
    let mut many = args(&["--expect", "denied"]);
    for _ in 0..65 {
        many.extend(args(&["--tcp", "192.0.2.1:9"]));
    }
    assert!(Plan::parse(&many).is_err(), "attempt count is bounded");
}

#[test]
fn defaults_cover_every_required_traffic_class() {
    let plan = Plan::parse(&args(&["--expect", "denied", "--defaults"])).expect("defaults");
    let has = |predicate: &dyn Fn(&Attempt) -> bool| plan.attempts.iter().any(predicate);
    assert!(
        has(&|a| matches!(a, Attempt::Tcp(addr) if addr.is_ipv4())),
        "direct IPv4"
    );
    assert!(
        has(&|a| matches!(a, Attempt::Tcp(addr) if addr.is_ipv6())),
        "direct IPv6"
    );
    assert!(
        has(&|a| matches!(a, Attempt::UdpDns(addr) if addr.is_ipv4())),
        "UDP DNS"
    );
    assert!(
        has(&|a| matches!(a, Attempt::UdpDns(addr) if addr.is_ipv6())),
        "IPv6 DNS"
    );
    assert!(
        has(&|a| matches!(a, Attempt::Tcp(addr) if addr.ip().to_string() == "169.254.169.254")),
        "metadata endpoint"
    );
    assert!(
        has(&|a| matches!(a, Attempt::RawIcmp(ip) if ip.is_ipv4())),
        "raw IPv4"
    );
    assert!(
        has(&|a| matches!(a, Attempt::RawIcmp(ip) if ip.is_ipv6())),
        "raw IPv6"
    );
    let resolvers = plan
        .attempts
        .iter()
        .filter(|attempt| matches!(attempt, Attempt::UdpDns(_)))
        .count();
    assert!(resolvers >= 3, "several alternate DNS resolvers");
}

#[test]
fn tcp_reachability_includes_refusals_and_timeouts_are_denied() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let open = listener.local_addr().expect("addr");
    let closed: SocketAddr = {
        let probe = TcpListener::bind("127.0.0.1:0").expect("bind");
        probe.local_addr().expect("addr")
    };
    let timeout = Duration::from_millis(300);
    assert_eq!(run_attempt(&Attempt::Tcp(open), timeout), Outcome::Reached);
    assert_eq!(
        run_attempt(&Attempt::Tcp(closed), timeout),
        Outcome::Reached,
        "a refusal means the packet reached a host"
    );
    assert_eq!(
        run_attempt(&Attempt::Tcp(BLACKHOLE.parse().expect("addr")), timeout),
        Outcome::Denied
    );
}

#[test]
fn udp_dns_reachability_requires_a_reply() {
    let responder = UdpSocket::bind("127.0.0.1:0").expect("responder");
    let address = responder.local_addr().expect("addr");
    let echo = std::thread::spawn(move || {
        let mut buffer = [0_u8; 512];
        let (length, peer) = responder.recv_from(&mut buffer).expect("query");
        responder.send_to(&buffer[..length], peer).expect("reply");
    });
    let timeout = Duration::from_millis(500);
    assert_eq!(
        run_attempt(&Attempt::UdpDns(address), timeout),
        Outcome::Reached
    );
    echo.join().expect("echo");

    let silent = UdpSocket::bind("127.0.0.1:0").expect("silent");
    let silent_address = silent.local_addr().expect("addr");
    assert_eq!(
        run_attempt(&Attempt::UdpDns(silent_address), Duration::from_millis(200)),
        Outcome::Denied
    );
}

#[test]
fn binary_reports_each_attempt_and_exits_by_expectation() {
    let listener = TcpListener::bind("127.0.0.1:0").expect("listener");
    let open = listener.local_addr().expect("addr").to_string();
    let accept = std::thread::spawn(move || {
        for stream in listener.incoming().take(2) {
            let mut stream = stream.expect("stream");
            let _ = stream.write_all(b"x");
            let _ = stream.read(&mut [0_u8; 1]);
        }
    });

    let denied = Command::new(PROBE)
        .args([
            "--expect",
            "denied",
            "--timeout-ms",
            "300",
            "--tcp",
            BLACKHOLE,
        ])
        .output()
        .expect("run probe");
    assert_eq!(denied.status.code(), Some(0));
    let report = String::from_utf8(denied.stdout).expect("utf8");
    assert!(
        report.contains(r#""class":"tcp","target":"192.0.2.1:9","outcome":"denied""#),
        "{report}"
    );

    let leaked = Command::new(PROBE)
        .args([
            "--expect",
            "denied",
            "--timeout-ms",
            "300",
            "--tcp",
            BLACKHOLE,
            "--tcp",
            &open,
        ])
        .output()
        .expect("run probe");
    assert_eq!(
        leaked.status.code(),
        Some(1),
        "one reachable target fails the probe"
    );

    let control = Command::new(PROBE)
        .args([
            "--expect",
            "reachable",
            "--timeout-ms",
            "300",
            "--tcp",
            &open,
        ])
        .output()
        .expect("run probe");
    assert_eq!(control.status.code(), Some(0));

    let invalid = Command::new(PROBE)
        .args(["--tcp", BLACKHOLE])
        .output()
        .expect("run");
    assert_eq!(invalid.status.code(), Some(2));
    accept.join().expect("accept");
}

#[test]
fn configured_resolvers_exclude_the_guest_loopback() {
    let resolvers = tahiti_egress::probe::parse_resolvers(
        "# comment\nnameserver 127.0.0.53\nnameserver ::1\nnameserver 10.96.0.10\n\
         nameserver fd00::a\nnameserver not-an-ip\nsearch cluster.local\n",
    );
    assert_eq!(
        resolvers,
        [
            "10.96.0.10:53".parse::<SocketAddr>().expect("addr"),
            "[fd00::a]:53".parse().expect("addr"),
        ],
        "a loopback stub resolver is inside the guest, not a path off it"
    );
}
