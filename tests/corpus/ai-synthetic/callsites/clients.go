// Synthetic W1-08e fixture: Gemini, Vertex AI, Ollama and Cohere clients.
package synthetic

import (
	"context"

	"github.com/cohere-ai/cohere-go/v2/client"
	"github.com/ollama/ollama/api"
	"google.golang.org/genai"
)

// genai.NewClient(ctx, nil) in a comment is not a construction.
func clients(ctx context.Context, key string) {
	g, _ := genai.NewClient(ctx, &genai.ClientConfig{APIKey: key})
	v, _ := genai.NewClient(ctx, &genai.ClientConfig{Backend: genai.BackendVertexAI, Project: "p", Location: "us-central1"})
	o, _ := api.ClientFromEnvironment()
	co := client.NewClient(client.WithToken(key))
	s := "client.NewClient()"
	_, _, _, _, _ = g, v, o, co, s
}
