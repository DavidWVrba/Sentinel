"""Write fictional Ethernet captures to disk without sending traffic."""

from pathlib import Path
from ipaddress import ip_address

import dpkt

HERE = Path(__file__).parent
BASE = 1_700_000_000


def frame(protocol, transport):
    packet = dpkt.ip.IP(
        src=ip_address("192.0.2.20").packed,
        dst=ip_address("192.0.2.30").packed,
        p=protocol,
        data=transport,
    )
    packet.len = len(packet)
    return bytes(dpkt.ethernet.Ethernet(type=dpkt.ethernet.ETH_TYPE_IP, data=packet))


def write(name, packets):
    with (HERE / name).open("wb") as stream:
        writer = dpkt.pcap.Writer(stream)
        for offset, packet in packets:
            writer.writepkt(packet, ts=BASE + offset)


def tcp(port, flags):
    return frame(dpkt.ip.IP_PROTO_TCP, dpkt.tcp.TCP(sport=50000, dport=port, flags=flags))


if __name__ == "__main__":
    write("ordinary.pcap", [
        (0, frame(dpkt.ip.IP_PROTO_UDP, dpkt.udp.UDP(sport=53000, dport=53, ulen=8))),
        (1, tcp(443, dpkt.tcp.TH_SYN)),
        (2, tcp(443, dpkt.tcp.TH_ACK)),
    ])
    write("port_burst.pcap", [
        (i / 4, tcp(20000 + i, dpkt.tcp.TH_SYN)) for i in range(40)
    ])
