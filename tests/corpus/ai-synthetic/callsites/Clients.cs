// Synthetic W1-08e fixture: Gemini, Vertex AI and Ollama clients.
using Google.Cloud.AIPlatform.V1;
using Google.GenAI;
using OllamaSharp;

// new OllamaApiClient(uri) in a comment is not a construction.
class Clients
{
    void Make(string key, Uri ollamaUri)
    {
        var gemini = new Client(apiKey: key);
        var vertex = PredictionServiceClient.Create();
        var ollama = new OllamaApiClient(ollamaUri);
        var s = "new OllamaApiClient(ollamaUri)";
    }
}
