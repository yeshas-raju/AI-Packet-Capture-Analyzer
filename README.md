# AI-Assisted Packet Capture Analyzer

A Python tool that reads Wireshark captures, finds why connections failed or were slow, and uses an LLM (Google Gemini) to explain the problem in plain English. A built-in fact checker verifies every number the AI quotes against the real measurements.

## How it works

1. **Capture**: traffic is recorded in Wireshark (filter `tcp or udp port 53`) and saved as `.pcapng`.
2. **Detect**: Scapy reads each packet; rules in `detectors.py` find TCP retransmissions, failed TCP handshakes and DNS failures (NXDOMAIN, unanswered queries).
3. **Summarize**: `summarize.py` turns thousands of packets into about 15 numbers. Raw packets never leave the machine.
4. **Explain**: `ai_explain.py` sends only the summary to Gemini and gets back JSON: category, explanation, evidence, next steps. Retries on 429/500/503 errors.
5. **Fact check**: `fact_check.py` compares the AI's evidence and category with the real numbers and flags anything made up.

## Results

Tested on captures of faults created on purpose:

| Capture | How the fault was created | Measured | AI said | Fact check |
| --- | --- | --- | --- | --- |
| healthy | normal traffic | 0 retransmissions, 0 DNS errors | healthy | pass |
| blocked_port | TCP connect to ports 81, 82, 8081 | 3 failed handshakes, 12 SYN retries | blocked_port | pass |
| dns_failure | wrong DNS server + non-existent domain | 6 NXDOMAIN, 5 unanswered | dns_failure | pass |
| packet_loss | Clumsy dropping 15% of inbound TCP | 390 retransmissions (5.5%) | packet_loss | pass |

**AI accuracy: 4/4. Fact check: 4/4.** See `results/`.

## Run it

```
python -m venv .venv
.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

Create a `.env` file with `GEMINI_API_KEY=your_key` and `GEMINI_MODEL=your_model`, then:

```
python analyze.py captures/your_capture.pcapng          # stats + AI + fact check
python analyze.py captures/your_capture.pcapng --no-ai  # stats only
python test_all.py                                      # score every capture
```

## Tools

Python, Scapy, Wireshark + Npcap, Google Gemini API (google-genai), python-dotenv, Clumsy (fault injection)

## Limitations

Small test set (one capture per fault); a simple retransmission rule; captures from one point only; QUIC traffic not analyzed.