package synthetic;

import com.cohere.api.Cohere;
import com.google.cloud.vertexai.VertexAI;
import com.google.genai.Client;

/** Synthetic W1-08e fixture: Gemini, Vertex AI and Cohere clients. */
final class Clients {
    void make(String key) {
        Client gemini = Client.builder().apiKey(key).build();
        Client fromEnv = new Client();
        VertexAI vertex = new VertexAI("p", "us-central1");
        Cohere cohere = Cohere.builder().token(key).build();
        // Cohere.builder() in a comment is not a construction.
        String s = "new Client()";
    }
}
