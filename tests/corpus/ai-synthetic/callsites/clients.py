"""Synthetic W1-08e fixture: Gemini, Vertex AI, Ollama and Cohere clients.

genai.Client() and ClientV2() in a docstring are not constructions.
"""

import os

import vertexai
from cohere import ClientV2
from google import genai
from ollama import AsyncClient, Client
from vertexai.generative_models import GenerativeModel


def clients(model_name, ollama_host):
    gemini = genai.Client(api_key=os.environ["GEMINI_API_KEY"])
    vertex_genai = genai.Client(vertexai=True, project="p", location="us-central1")
    vertexai.init(project="p", location="us-central1")
    vertex_model = GenerativeModel(model_name)
    local = Client(host=ollama_host)
    local_async = AsyncClient()
    co = ClientV2()
    # co = ClientV2()
    note = "Client() is not a construction in a string"
    return gemini, vertex_genai, vertex_model, local, local_async, co, note
