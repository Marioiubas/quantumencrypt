"""Synthetic negatives for the AI corpus (tests/corpus/README.md, "AI corpus").

Nothing in this file is an AI asset. This docstring names gpt-4o,
claude-sonnet-4-5 and https://api.openai.com/v1 in prose only.
"""

import hashlib
import uuid

# Requests used to go to https://api.anthropic.com/v1/messages directly; they
# now go through the gateway. OPENAI_API_KEY is read by the deployment only.

CONTENT_SHA256 = "9f86d081884c7d659a2feaea0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a0"
REQUEST_ID = "3f2b8c1e-7d4a-4f9e-a2c3-5b6d7e8f9a0b"
THUMBNAIL_B64 = "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNkYPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
SKETCH_ID = "sk-sketch-20260101"
HELP = "Set OPENAI_API_KEY in your environment before running the CLI."
DOCS_URL = "https://platform.openai.com/docs/models"
GATEWAY_URL = "https://ai-gateway.internal.example/v1"
BENCHMARK_NOTE = "Results are compared with gpt-4-class systems in the appendix."

# Placeholders: reported at low confidence by design, so labelled optional.
PLACEHOLDER_KEY = "sk-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"
ANTHROPIC_API_KEY = "your-anthropic-api-key-here"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def new_request_id() -> str:
    return str(uuid.uuid4())
