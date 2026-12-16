from scapy.all import IP, IPv6, TCP, UDP, DNS


def get_ips(pkt):
    if IP in pkt:
        return pkt[IP].src, pkt[IP].dst
    if IPv6 in pkt:
        return pkt[IPv6].src, pkt[IPv6].dst
    return None, None


def count_protocols(packets):
    counts = {"total": len(packets), "tcp": 0, "udp": 0, "dns": 0, "other": 0}
    for pkt in packets:
        if TCP in pkt:
            counts["tcp"] += 1
        elif UDP in pkt:
            counts["udp"] += 1
        else:
            counts["other"] += 1
        if DNS in pkt:
            counts["dns"] += 1
    return counts


def find_tcp_retransmissions(packets):
    seen = set()
    retrans = []
    for pkt in packets:
        if TCP not in pkt:
            continue
        src, dst = get_ips(pkt)
        tcp = pkt[TCP]
        payload_len = len(tcp.payload)
        is_syn = "S" in str(tcp.flags)
        if payload_len == 0 and not is_syn:
            continue
        key = (src, dst, tcp.sport, tcp.dport, tcp.seq, payload_len, str(tcp.flags))
        if key in seen:
            retrans.append({"src": src, "dst": dst, "dport": tcp.dport,
                            "seq": tcp.seq, "syn": is_syn})
        else:
            seen.add(key)
    return retrans

def find_failed_handshakes(packets):
    attempts = {}
    for pkt in packets:
        if TCP not in pkt:
            continue
        src, dst = get_ips(pkt)
        tcp = pkt[TCP]
        flags = str(tcp.flags)
        if flags == "S":
            key = (src, dst, tcp.dport)
            attempts.setdefault(key, {"syns": 0, "synack": False, "rst": False})
            attempts[key]["syns"] += 1
        elif "S" in flags and "A" in flags:
            key = (dst, src, tcp.sport)
            if key in attempts:
                attempts[key]["synack"] = True
        elif "R" in flags:
            key = (dst, src, tcp.sport)
            if key in attempts and not attempts[key]["synack"]:
                attempts[key]["rst"] = True

    failed = []
    for (client, server, port), info in attempts.items():
        if info["synack"]:
            continue
        failed.append({"client": client, "server": server, "port": port,
                       "syn_attempts": info["syns"],
                       "result": "refused" if info["rst"] else "timeout"})
    return failed

RCODES = {1: "FORMERR", 2: "SERVFAIL", 3: "NXDOMAIN", 4: "NOTIMP", 5: "REFUSED"}


def find_dns_failures(packets):
    queries = {}
    errors = []
    for pkt in packets:
        if DNS not in pkt or UDP not in pkt:
            continue
        if 53 not in (pkt[UDP].sport, pkt[UDP].dport):
            continue
        dns = pkt[DNS]
        src, dst = get_ips(pkt)
        name = dns.qd.qname.decode(errors="ignore").rstrip(".") if dns.qd else "?"
        if dns.qr == 0:
            queries[(dns.id, src, dst)] = {"name": name, "server": dst, "answered": False}
        else:
            key = (dns.id, dst, src)
            if key in queries:
                queries[key]["answered"] = True
            if dns.rcode != 0:
                errors.append({"name": name, "server": src,
                               "error": RCODES.get(dns.rcode, f"rcode {dns.rcode}")})
    unanswered = [q for q in queries.values() if not q["answered"]]
    return {"queries": len(queries), "errors": errors, "unanswered": unanswered}