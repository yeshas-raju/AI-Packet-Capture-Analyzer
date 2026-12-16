import json
import sys
from summarize import build_summary

summary = build_summary(sys.argv[1])
print(json.dumps(summary, indent=2))

import ai_explain
print(json.dumps(ai_explain.explain(summary), indent=2))