"""Synthetic: an AI client configured in code."""

import os

from openai import OpenAI

# Old setup, kept for reference: https://api.anthropic.com/v1
client = OpenAI(api_key=os.environ["OPENAI_API_KEY"], base_url="https://api.openai.com/v1")

FALLBACK_KEY = "sk-proj-xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx"


def summarise(text):
    return client.chat.completions.create(model="gpt-4o", messages=[{"role": "user", "content": text}])
