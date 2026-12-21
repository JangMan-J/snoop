#![allow(dead_code)]

use anyhow::Result;
use reqwest::{Client, Response};
use serde_json::Value;

pub struct ProxyTestClient {
    client: Client,
    proxy_url: Option<String>,
}

impl ProxyTestClient {
    pub fn new_direct() -> Result<Self> {
        let client = Client::builder()
            .danger_accept_invalid_certs(true)
            .build()?;
        Ok(Self {
            client,
            proxy_url: None,
        })
    }

    pub fn new_with_proxy(proxy_port: u16) -> Result<Self> {
        let proxy_url = format!("http://127.0.0.1:{}", proxy_port);
        let proxy = reqwest::Proxy::all(&proxy_url)?;
        let client = Client::builder()
            .proxy(proxy)
            .danger_accept_invalid_certs(true)
            .build()?;
        Ok(Self {
            client,
            proxy_url: Some(proxy_url),
        })
    }

    pub async fn post_json(
        &self,
        url: &str,
        body: &Value,
        headers: &[(&str, &str)],
    ) -> Result<Response> {
        let mut req = self.client.post(url).json(body);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = req.send().await?;
        Ok(resp)
    }

    pub async fn get(&self, url: &str, headers: &[(&str, &str)]) -> Result<Response> {
        let mut req = self.client.get(url);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = req.send().await?;
        Ok(resp)
    }

    pub async fn post_raw(
        &self,
        url: &str,
        bytes: Vec<u8>,
        headers: &[(&str, &str)],
    ) -> Result<Response> {
        let mut req = self.client.post(url).body(bytes);
        for (k, v) in headers {
            req = req.header(*k, *v);
        }
        let resp = req.send().await?;
        Ok(resp)
    }
}
