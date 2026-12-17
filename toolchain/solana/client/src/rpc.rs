//! HTTP JSON-RPC transport and injectable test transport.
use anyhow::{Context, Result, ensure};
use async_trait::async_trait;
use jsonrpsee::{
    core::client::ClientT,
    http_client::{HttpClient, HttpClientBuilder},
};
use serde_json::Value;
use std::time::Duration;

#[async_trait]
pub trait SolanaRpc: Send + Sync {
    async fn request(&self, method: &str, params: Value) -> Result<Value>;
}
pub struct HttpRpc(HttpClient);
impl HttpRpc {
    pub fn new(url: &str) -> Result<Self> {
        ensure!(
            url.starts_with("http://") || url.starts_with("https://"),
            "Solana RPC requires HTTP(S)"
        );
        Ok(Self(
            HttpClientBuilder::default()
                .request_timeout(Duration::from_secs(30))
                .build(url)?,
        ))
    }
}
#[async_trait]
impl SolanaRpc for HttpRpc {
    async fn request(&self, method: &str, params: Value) -> Result<Value> {
        let params = params.as_array().context("RPC params must be an array")?.clone();
        Ok(self.0.request(method, params).await?)
    }
}
