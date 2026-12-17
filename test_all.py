import time
from pathlib import Path

from summarize import build_summary
import ai_explain
import fact_check

rows = []
for path in sorted(Path("captures").glob("*.pcap*")):
    expected = path.stem.rsplit("_", 1)[0]
    print(f"Analyzing {path.name}...")
    summary = build_summary(str(path))
    try:
        answer = ai_explain.explain(summary, tries=6)
    except Exception as e:
        print(f"  Gemini failed on {path.name}: {e.__class__.__name__}")
        rows.append((path.name, expected, "ERROR", False))
        continue
    check = fact_check.check(answer, summary)
    rows.append((path.name, expected, answer.get("category"), check["passed"]))
    time.sleep(5)

print()
print(f"{'capture':28} {'expected':14} {'AI said':14} {'fact check'}")
for name, exp, got, ok in rows:
    print(f"{name:28} {exp:14} {str(got):14} {'pass' if ok else 'FLAGGED'}")

correct = sum(1 for _, exp, got, _ in rows if exp == got)
checked = sum(1 for *_, ok in rows if ok)
print(f"\nAI accuracy: {correct}/{len(rows)} correct")
print(f"Fact check: {checked}/{len(rows)} answers fully backed by the data")