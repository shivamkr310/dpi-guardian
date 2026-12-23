import argparse
import json
from pathlib import Path

from .analyzer import analyse_pcap


def main() -> None:
    parser = argparse.ArgumentParser(description="Summarise an authorised PCAP capture.")
    parser.add_argument("--input", required=True, help="Path to a PCAP or PCAPNG file")
    parser.add_argument("--output", default="reports/summary.json", help="JSON report path")
    args = parser.parse_args()

    report = analyse_pcap(args.input)
    output = Path(args.output)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
    print(f"Analysed {report.packet_count} packets ({report.total_bytes} bytes).")
    print(f"Report written to {output}")


if __name__ == "__main__":
    main()
