# DPI Guardian

A small offline network-traffic inspection tool for learning packet analysis and defensive network monitoring.

DPI Guardian reads PCAP/PCAPNG files supplied by the user and produces a protocol summary, endpoint statistics, DNS observations, and a machine-readable report. It does not capture traffic, scan hosts, or modify network packets.

## Requirements

- Python 3.10+
- Scapy 2.5+

## Setup

```bash
python -m venv .venv
# Windows: .venv\Scripts\activate
# macOS/Linux: source .venv/bin/activate
pip install -r requirements.txt
```

## Usage

```bash
python -m dpi_guardian --input samples/example.pcap --output reports/summary.json
```

Use a PCAP file that you own or are authorised to analyse. Packet contents can contain personal or confidential information; keep reports private.

## What it reports

- Packet and byte totals
- IPv4 source/destination frequency
- Transport protocol counts (TCP, UDP, ICMP and other)
- Common destination ports
- DNS query names where visible in the capture

Encrypted application payloads are not decrypted. Port-based labels are only hints, not proof of the application protocol.

## Tests

```bash
python -m pytest -q
```

## Current scope

This is an offline learning project. It is not a replacement for an IDS, firewall, or commercial DPI appliance.
