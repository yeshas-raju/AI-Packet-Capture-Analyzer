import json
import os
import time

from dotenv import load_dotenv
from google import genai
from google.genai import errors, types

load_dotenv()

CATEGORIES = ["healthy", "blocked_port", "dns_failure", "packet_loss", "other"]

PROMPT = """You are a network troubleshooting assistant.
Below is a JSON summary of a packet capture. It was made by a Python script,
so every number in it is exact. Use ONLY these numbers. Do not guess numbers.

Reply with JSON only, in exactly this shape:
{{
  "category": one of {categories},
  "explanation": "2-4 plain-English sentences on why connections were slow or failed",
  "evidence": [{{"field": "<a field name from the summary>", "value": <its number>}}],
  "next_steps": ["short fix or check", "..."]
}}

Summary:
{summary}
"""


def explain(summary, tries=4):
    client = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
    model = os.environ["GEMINI_MODEL"]
    prompt = PROMPT.format(categories=CATEGORIES,
                           summary=json.dumps(summary, indent=2))

    for attempt in range(1, tries + 1):
        try:
            response = client.models.generate_content(
                model=model,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    temperature=0.2,
                ),
            )
            return json.loads(response.text)
        except errors.APIError as e:
            if e.code not in (429, 500, 503) or attempt == tries:
                raise
            wait = 10 * attempt
            print(f"Gemini busy (error {e.code}). Try {attempt} of {tries} failed, waiting {wait}s...")
            time.sleep(wait)