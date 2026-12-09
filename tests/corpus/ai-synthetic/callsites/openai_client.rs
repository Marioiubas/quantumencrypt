//! Synthetic W1-08e fixture: async-openai configuration values are not
//! client constructions; `Client::new()` and `Client::with_config(..)` are.
//! A comment naming Client::with_config(config) is not one either.
use async_openai::{config::OpenAIConfig, Client};
use ollama_rs::Ollama;

pub fn clients(key: &str) {
    let config = OpenAIConfig::new().with_api_key(key);
    let client = Client::with_config(config);
    let default_client: Client<OpenAIConfig> = Client::new();
    let gateway = Client::with_config(OpenAIConfig::new().with_api_base("https://gw.corp.example/v1"));
    let http = reqwest::Client::new();
    let local = Ollama::default();
    let text = "Client::with_config(config)";
    let _ = (client, default_client, gateway, http, local, text);
}
