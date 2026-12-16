import json
import sys
from summarize import build_summary
import fact_check

summary = build_summary(sys.argv[1])
print(json.dumps(summary, indent=2))

fake_answer = {
    "category": "packet_loss",
    "evidence": [
        {"field": "tcp_retransmissions", "value": 12},
        {"field": "jitter_ms", "value": 40},
    ],
}
print(fact_check.check(fake_answer, summary))