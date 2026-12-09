// Synthetic W1-08e fixture: Gemini, Vertex AI, Ollama and Cohere clients.
import { GoogleGenAI } from "@google/genai";
import { GoogleGenerativeAI } from "@google/generative-ai";
import { VertexAI } from "@google-cloud/vertexai";
import { Ollama } from "ollama";
import { CohereClientV2 } from "cohere-ai";

declare const key: string;
declare const ollamaHost: string;

// new GoogleGenAI({}) in a comment is not a construction.
export const gemini = new GoogleGenAI({ apiKey: process.env.GEMINI_API_KEY });
export const legacy = new GoogleGenerativeAI(key);
export const vertex = new VertexAI({ project: "p", location: "us-central1" });
export const ollama = new Ollama({ host: ollamaHost });
export const cohere = new CohereClientV2({ token: process.env.CO_API_KEY });
export const s = "new Ollama()";
