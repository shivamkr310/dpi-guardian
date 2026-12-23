from scapy.all import Ether, IP, TCP, UDP, DNS, DNSQR

from dpi_guardian.analyzer import analyse_packets


def test_counts_tcp_udp_and_endpoints():
    packets = [
        Ether() / IP(src="10.0.0.1", dst="10.0.0.2") / TCP(sport=1234, dport=443),
        Ether() / IP(src="10.0.0.1", dst="10.0.0.3") / UDP(sport=1234, dport=53),
    ]
    report = analyse_packets(packets)

    assert report.packet_count == 2
    assert report.protocols == {"tcp": 1, "udp": 1}
    assert report.top_sources[0] == {"address": "10.0.0.1", "packets": 2}
    assert report.destination_ports[0] == {"port": 443, "packets": 1}


def test_extracts_visible_dns_query():
    packet = Ether() / IP(src="10.0.0.2", dst="8.8.8.8") / UDP(dport=53)
    packet = packet / DNS(qd=DNSQR(qname="example.org"))
    report = analyse_packets([packet])

    assert report.dns_queries[0]["domain"] == "example.org"
