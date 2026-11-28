"""Analyze packet headers from a saved capture."""

from collections import Counter, defaultdict, deque
from datetime import datetime, timezone

from ipaddress import ip_address

import dpkt

MAX_PACKETS = 50_000
WINDOW_SECONDS = 10
PORT_THRESHOLD = 20


def timestamp(value):
    return datetime.fromtimestamp(value, timezone.utc).isoformat(timespec="milliseconds")


def port_bursts(groups):
    findings = []
    for (source, destination), attempts in groups.items():
        window = deque()
        ports = Counter()
        for time, port in sorted(attempts):
            window.append((time, port))
            ports[port] += 1
            while time - window[0][0] > WINDOW_SECONDS:
                _, expired_port = window.popleft()
                ports[expired_port] -= 1
                if not ports[expired_port]:
                    del ports[expired_port]
            if len(ports) >= PORT_THRESHOLD:
                findings.append({
                    "source": source,
                    "destination": destination,
                    "ports": sorted(ports),
                    "attempts": len(window),
                    "start": timestamp(window[0][0]),
                    "end": timestamp(time),
                })
                break
    return sorted(findings, key=lambda finding: finding["start"])


def analyze(stream):
    packets = 0
    protocols = Counter()
    hosts = set()
    pairs = Counter()
    attempts = defaultdict(list)
    truncated = False
    magic = stream.read(4)
    stream.seek(0)
    reader = dpkt.pcapng.Reader if magic == b"\x0a\x0d\x0d\x0a" else dpkt.pcap.Reader
    capture = reader(stream)
    if capture.datalink() != dpkt.pcap.DLT_EN10MB:
        raise ValueError("Only Ethernet captures are supported")
    for time, raw in capture:
        if packets == MAX_PACKETS:
            truncated = True
            break
        packets += 1
        network = dpkt.ethernet.Ethernet(raw).data
        if not isinstance(network, (dpkt.ip.IP, dpkt.ip6.IP6)):
            protocols["Non-IP"] += 1
            continue
        source, destination = str(ip_address(network.src)), str(ip_address(network.dst))
        hosts.update((source, destination))
        pairs[source, destination] += 1
        transport = network.data
        if isinstance(transport, dpkt.tcp.TCP):
            protocol = "TCP"
            if transport.flags & dpkt.tcp.TH_SYN and not transport.flags & dpkt.tcp.TH_ACK:
                attempts[source, destination].append((float(time), transport.dport))
        elif isinstance(transport, dpkt.udp.UDP):
            protocol = "UDP"
        elif isinstance(transport, (dpkt.icmp.ICMP, dpkt.icmp6.ICMP6)):
            protocol = "ICMP"
        else:
            protocol = "Other IP"
        protocols[protocol] += 1
    return {
        "packets": packets,
        "hosts": len(hosts),
        "flows": len(pairs),
        "protocols": protocols.most_common(),
        "pairs": pairs.most_common(15),
        "findings": port_bursts(attempts),
        "truncated": truncated,
    }
