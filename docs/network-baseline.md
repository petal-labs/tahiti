# Sandbox node network baseline

Sandbox pods run only on dedicated nodes. Each of those nodes enforces a
deny-all nftables ruleset that does not depend on the CNI (ADR-018). This page
covers installing, verifying, and testing it.

## Supported traffic classes

All of the following are denied for sandbox pods. The rules match addresses
and interfaces, so ports and protocols cannot be used to slip past them.

| Class | Enforcement |
| --- | --- |
| TCP and UDP to any external address, IPv4 or IPv6 | Forward hook, pod CIDR and pod interface |
| DNS to the configured or any alternate resolver | Forward hook (external), input hook (node-local) |
| Raw sockets and ICMP | Same rules; no protocol is exempt |
| Metadata endpoints (`169.254.169.254`, `fd00:ec2::254`) | Forward hook, or input hook when proxied on the node |
| Node services, including over IPv6 link-local | Input hook, pod interface |
| Other pods on the same node | Bridge forward hook, plus forward hook for routed CNIs |

## Installing on a node

Run on each sandbox node as root. Pass the node's pod CIDRs (see
`kubectl get node <node> -o jsonpath='{.spec.podCIDRs}'`) and the host-side
pod interface globs for your CNI, for example `veth*` for bridge or ptp
plugins, `cali*` for Calico, or `lxc*` for Cilium. Include the CNI bridge,
such as `cni0`, when pods share one.

```sh
sudo deploy/node/install-sandbox-deny.sh \
  --pod-cidr 10.244.3.0/24 --pod-cidr fd00:10:244:3::/64 --pod-interface 'veth*'
```

The installer:

- writes nothing unless the ruleset renders and parses;
- installs `/etc/tahiti/sandbox-deny.nft`, the verifier, the load unit, a
  10-second re-verify timer, and a kubelet drop-in that requires the load unit;
- loads and verifies the ruleset.

When the egress proxy (ADR-019) is deployed, add `--proxy <ip:port>` (IPv4
or `[IPv6]:port`, up to four) to admit TCP from sandbox pods to exactly that
address and port, plus its established replies. The tahiti service runs the
proxy in its own pod (ADR-059), whose address changes, so `--proxy` also
takes the system nodes' pod range and the port,
`--proxy <system-node-pod-cidr>:8444`. A range is never `/0` and never
admits a sandbox pod. Run the proxy off sandbox nodes.

Add `--manager <cidr>` (up to four) with the pod ranges of the system nodes
the tahiti service runs on. It admits TCP from those ranges to exactly the
guest helper port, 7443, of a sandbox pod, plus the established replies, so
the service can reach each sandbox's guest (ADR-058). A sandbox pod is never
admitted as a manager, even inside a manager range or with a forged manager
source: new connections are matched only after the pod-interface drops, so
`--manager` requires `--pod-interface`. A sandbox pod still cannot open any
connection itself. The proxy and manager exceptions are the
ruleset's only allow rules.

Then taint and label the node as it prints:

```sh
kubectl taint node <node> tahiti.dev/sandbox=true:NoSchedule
kubectl label node <node> tahiti.dev/network-baseline=v1
```

The Kubernetes driver schedules sandboxes only onto nodes with that label,
and status fails closed for a sandbox placed anywhere else. Do not run
firewalld, ufw, or other tools that flush nftables on sandbox nodes. Use a
namespace dedicated to Tahiti.

To check a node at any time, run:

```sh
sudo /usr/local/lib/tahiti/verify-sandbox-deny.sh
```

It exits 0 only when the live tables exactly match the pinned file. The timer
runs it with `--repair`, which reloads the file after any change.

## Testing

The guest-fixture proof requires Linux and root:

```sh
./tests/network_baseline_contract.sh
cargo build -p tahiti-egress-probe
sudo tests/network_baseline_fixture.sh target/debug/tahiti-egress-probe
```

The live proof requires a dedicated namespace, an attested Kata node, and
the probe image built from `deploy/images/egress-probe/Containerfile` and
pushed by digest:

```sh
TAHITI_LIVE_NAMESPACE=<ns> TAHITI_LIVE_PROBE_IMAGE=<image@sha256:...> \
  cargo test -p tahiti-driver-k8s --test live_egress -- --ignored
```

`tahiti-egress-probe --expect denied --defaults` tries the following and exits
0 only if every attempt is denied:

- public IPv4 and IPv6 addresses;
- the metadata addresses;
- three public resolvers on both families;
- every non-loopback `nameserver` in `/etc/resolv.conf` (a loopback stub
  resolver is inside the guest; its upstream traffic is what the other
  attempts test);
- raw ICMP on both families.

It prints one JSON line per attempt.
