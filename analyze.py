import argparse
import json

from summarize import build_summary
import fact_check


def main():
    parser = argparse.ArgumentParser(description="AI-assisted packet capture analyzer")
    parser.add_argument("pcap", help="path to a .pcap or .pcapng file")
    parser.add_argument("--no-ai", action="store_true", help="skip the Gemini call")
    args = parser.parse_args()

    summary = build_summary(args.pcap)
    print("=== Traffic summary (from Scapy) ===")
    print(json.dumps(summary, indent=2))

    if args.no_ai:
        return

    import ai_explain
    answer = ai_explain.explain(summary)
    print("\n=== AI explanation (Gemini) ===")
    print("Category:", answer.get("category"))
    print(answer.get("explanation"))
    for step in answer.get("next_steps", []):
        print(" -", step)

    result = fact_check.check(answer, summary)
    print("\n=== Fact check ===")
    if result["passed"]:
        print("PASSED: every number and the category match the real stats.")
    else:
        print("WARNING: the AI said things the data does not support:")
        for p in result["problems"]:
            print(" -", p)


if __name__ == "__main__":
    main()