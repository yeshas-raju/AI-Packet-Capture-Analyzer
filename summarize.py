from collections import Counter
from scapy.all import rdpcap

import detectors


def build_summary(pcap_path):
    packets = rdpcap(str(pcap_path))
    retrans = detectors.find_tcp_retransmissions(packets)
    failed = detectors.find_failed_handshakes(packets)
    dns = detectors.find_dns_failures(packets)
    counts = detectors.count_protocols(packets)

    tcp_data = max(counts["tcp"], 1)
    duration = float(packets[-1].time - packets[0].time) if len(packets) > 1 else 0.0

    return {
        "capture_file": str(pcap_path),
        "duration_seconds": round(duration, 1),
        "packet_counts": counts,
        "tcp_retransmissions": len(retrans),
        "tcp_retransmission_percent": round(100 * len(retrans) / tcp_data, 1),
        "syn_retransmissions": sum(1 for r in retrans if r["syn"]),
        "failed_handshakes": len(failed),
        "failed_handshake_examples": failed[:5],
        "dns_queries": dns["queries"],
        "dns_errors": len(dns["errors"]),
        "dns_error_types": dict(Counter(e["error"] for e in dns["errors"])),
        "dns_unanswered": len(dns["unanswered"]),
        "dns_failure_examples": (dns["errors"] + dns["unanswered"])[:5],
    }