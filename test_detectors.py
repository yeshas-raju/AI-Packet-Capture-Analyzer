from scapy.all import rdpcap
import detectors

packets = rdpcap("captures/healthy_1.pcapng")
print(detectors.count_protocols(packets))
retrans = detectors.find_tcp_retransmissions(packets)
print("Retransmissions found:", len(retrans))
failed = detectors.find_failed_handshakes(packets)
print("Failed handshakes:", len(failed), failed)

dns_result = detectors.find_dns_failures(packets)
print("DNS queries:", dns_result["queries"])
print("DNS errors:", dns_result["errors"])
print("DNS unanswered:", dns_result["unanswered"])