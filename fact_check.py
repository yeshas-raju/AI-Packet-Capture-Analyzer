def expected_categories(summary):
    ok = set()
    if summary["failed_handshakes"] > 0:
        ok.add("blocked_port")
    if summary["dns_errors"] > 0 or summary["dns_unanswered"] > 0:
        ok.add("dns_failure")
    if summary["tcp_retransmissions"] - summary["syn_retransmissions"] > 0:
        ok.add("packet_loss")
    if not ok:
        ok.add("healthy")
    return ok


def check(ai_answer, summary):
    problems = []

    for item in ai_answer.get("evidence", []):
        field = item.get("field")
        value = item.get("value")
        if field not in summary:
            problems.append(f"AI cited a field that does not exist: {field}")
        elif summary[field] != value:
            problems.append(f"AI said {field} = {value}, real value is {summary[field]}")

    category = ai_answer.get("category")
    supported = expected_categories(summary)
    if category not in supported:
        problems.append(f"AI chose '{category}', but the numbers support {sorted(supported)}")

    return {"passed": not problems, "problems": problems, "supported_categories": sorted(supported)}