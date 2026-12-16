from scapy.all import rdpcap, IP, TCP, DNS

packets = rdpcap("captures/healthy_1.pcapng")
print("Total packets:", len(packets))

for pkt in packets[:10]:
    print(pkt.summary())

for pkt in packets:
    if TCP in pkt and IP in pkt:
        print("First TCP packet:")
        print("  From", pkt[IP].src, "port", pkt[TCP].sport)
        print("  To  ", pkt[IP].dst, "port", pkt[TCP].dport)
        print("  Flags:", pkt[TCP].flags, " Seq:", pkt[TCP].seq)
        break

tcp_count = 0
dns_count = 0
for pkt in packets:
    if TCP in pkt:
        tcp_count += 1
    if DNS in pkt:
        dns_count += 1
print("TCP packets:", tcp_count, " DNS packets:", dns_count)