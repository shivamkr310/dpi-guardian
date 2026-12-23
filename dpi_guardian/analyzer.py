from collections import Counter
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any

from scapy.all import IP, TCP, UDP, ICMP, DNS, DNSQR, rdpcap


@dataclass
class CaptureReport:
    source_file: str
    packet_count: int
    total_bytes: int
    protocols: dict[str, int]
    top_sources: list[dict[str, Any]]
    top_destinations: list[dict[str, Any]]
    destination_ports: list[dict[str, Any]]
    dns_queries: list[dict[str, Any]]

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


def analyse_packets(packets: list[Any], source_file: str = "<memory>") -> CaptureReport:
    protocols = Counter()
    sources = Counter()
    destinations = Counter()
    ports = Counter()
    dns_names = Counter()
    total_bytes = 0

    for packet in packets:
        total_bytes += len(packet)

        if IP not in packet:
            protocols["non-ip"] += 1
            continue

        ip = packet[IP]
        sources[ip.src] += 1
        destinations[ip.dst] += 1

        if TCP in packet:
            protocols["tcp"] += 1
            ports[int(packet[TCP].dport)] += 1
        elif UDP in packet:
            protocols["udp"] += 1
            ports[int(packet[UDP].dport)] += 1
        elif ICMP in packet:
            protocols["icmp"] += 1
        else:
            protocols["other-ip"] += 1

        if DNS in packet and packet[DNS].qd is not None:
            query = packet[DNS].qd
            if DNSQR in query:
                name = query[DNSQR].qname
                if isinstance(name, bytes):
                    name = name.decode("utf-8", errors="replace")
                dns_names[str(name).rstrip(".")] += 1

    def top(counter: Counter, key: str, limit: int = 10) -> list[dict[str, Any]]:
        return [{key: name, "packets": count} for name, count in counter.most_common(limit)]

    return CaptureReport(
        source_file=source_file,
        packet_count=len(packets),
        total_bytes=total_bytes,
        protocols=dict(protocols),
        top_sources=top(sources, "address"),
        top_destinations=top(destinations, "address"),
        destination_ports=top(ports, "port"),
        dns_queries=top(dns_names, "domain"),
    )


def analyse_pcap(path: str | Path) -> CaptureReport:
    capture_path = Path(path)
    if not capture_path.is_file():
        raise FileNotFoundError(f"Capture file not found: {capture_path}")
    packets = rdpcap(str(capture_path))
    return analyse_packets(list(packets), source_file=capture_path.name)
