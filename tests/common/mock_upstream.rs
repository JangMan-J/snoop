#![allow(dead_code)]

use anyhow::Result;
use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::task::JoinHandle;

#[derive(Debug, Clone)]
pub struct RecordedRequest {
    pub method: String,
    pub path: String,
    pub headers: BTreeMap<String, String>,
    pub body: Vec<u8>,
}

#[derive(Clone)]
pub enum MockResponseBody {
    Json(String),
    SseEvents(Vec<String>),
    RawBytes(Vec<u8>),
}

pub struct MockUpstreamServer {
    pub port: u16,
    pub url: String,
    pub requests: Arc<Mutex<Vec<RecordedRequest>>>,
    pub response_body: Arc<Mutex<MockResponseBody>>,
    pub response_status: Arc<Mutex<u16>>,
    server_handle: Option<JoinHandle<()>>,
}

impl MockUpstreamServer {
    pub async fn start() -> Result<Self> {
        Self::start_with_response(200, MockResponseBody::Json(
            r#"{"id":"msg_mock_123","type":"message","role":"assistant","content":[{"type":"text","text":"Hello world from mock upstream"}],"model":"claude-3-5-sonnet-20241022","stop_reason":"end_turn","usage":{"input_tokens":10,"output_tokens":15}}"#.to_string()
        )).await
    }

    pub async fn start_with_response(status: u16, body: MockResponseBody) -> Result<Self> {
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let addr = listener.local_addr()?;
        let port = addr.port();
        let url = format!("http://127.0.0.1:{}", port);

        let requests = Arc::new(Mutex::new(Vec::new()));
        let response_body = Arc::new(Mutex::new(body));
        let response_status = Arc::new(Mutex::new(status));

        let reqs_clone = Arc::clone(&requests);
        let resp_body_clone = Arc::clone(&response_body);
        let resp_status_clone = Arc::clone(&response_status);

        let handle = tokio::spawn(async move {
            loop {
                if let Ok((mut stream, _)) = listener.accept().await {
                    let reqs = Arc::clone(&reqs_clone);
                    let body_spec = Arc::clone(&resp_body_clone);
                    let status_spec = Arc::clone(&resp_status_clone);

                    tokio::spawn(async move {
                        let _ =
                            Self::handle_client(&mut stream, reqs, body_spec, status_spec).await;
                    });
                }
            }
        });

        Ok(Self {
            port,
            url,
            requests,
            response_body,
            response_status,
            server_handle: Some(handle),
        })
    }

    pub async fn set_response(&self, status: u16, body: MockResponseBody) {
        *self.response_status.lock().unwrap() = status;
        *self.response_body.lock().unwrap() = body;
    }

    pub fn get_requests(&self) -> Vec<RecordedRequest> {
        self.requests.lock().unwrap().clone()
    }

    pub fn clear_requests(&self) {
        self.requests.lock().unwrap().clear();
    }

    async fn handle_client(
        stream: &mut TcpStream,
        requests: Arc<Mutex<Vec<RecordedRequest>>>,
        response_body: Arc<Mutex<MockResponseBody>>,
        response_status: Arc<Mutex<u16>>,
    ) -> Result<()> {
        let mut buffer = Vec::new();
        let mut tmp = [0u8; 8192];

        let offset = loop {
            let n = stream.read(&mut tmp).await?;
            if n == 0 {
                if buffer.is_empty() {
                    return Ok(());
                }
                break None;
            }
            buffer.extend_from_slice(&tmp[..n]);

            let mut headers_buf = [httparse::EMPTY_HEADER; 64];
            let mut req_parse = httparse::Request::new(&mut headers_buf);
            if let Ok(httparse::Status::Complete(off)) = req_parse.parse(&buffer) {
                break Some(off);
            }
        };

        let offset = match offset {
            Some(o) => o,
            None => return Ok(()),
        };

        let mut headers_buf = [httparse::EMPTY_HEADER; 64];
        let mut req_parse = httparse::Request::new(&mut headers_buf);
        req_parse.parse(&buffer)?;

        let method = req_parse.method.unwrap_or("GET").to_string();
        let path = req_parse.path.unwrap_or("/").to_string();
        let mut headers = BTreeMap::new();
        let mut content_length = 0;

        for h in req_parse.headers.iter() {
            if !h.name.is_empty() {
                let k = h.name.to_lowercase();
                let v = String::from_utf8_lossy(h.value).trim().to_string();
                if k == "content-length" {
                    content_length = v.parse().unwrap_or(0);
                }
                headers.insert(k, v);
            }
        }

        let mut body_bytes = buffer[offset..].to_vec();
        while body_bytes.len() < content_length {
            let needed = content_length - body_bytes.len();
            let read_chunk = needed.min(8192);
            let mut chunk_buf = vec![0u8; read_chunk];
            let n = stream.read(&mut chunk_buf).await?;
            if n == 0 {
                break;
            }
            body_bytes.extend_from_slice(&chunk_buf[..n]);
        }

        requests.lock().unwrap().push(RecordedRequest {
            method,
            path,
            headers,
            body: body_bytes,
        });

        let status = *response_status.lock().unwrap();
        let body_choice = response_body.lock().unwrap().clone();

        match body_choice {
            MockResponseBody::Json(json) => {
                let resp = format!(
                    "HTTP/1.1 {} OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                    status,
                    json.len(),
                    json
                );
                stream.write_all(resp.as_bytes()).await?;
                stream.flush().await?;
            }
            MockResponseBody::RawBytes(bytes) => {
                let resp_head = format!(
                    "HTTP/1.1 {} OK\r\nContent-Type: application/octet-stream\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    status,
                    bytes.len()
                );
                stream.write_all(resp_head.as_bytes()).await?;
                stream.write_all(&bytes).await?;
                stream.flush().await?;
            }
            MockResponseBody::SseEvents(events) => {
                let resp_head = format!(
                    "HTTP/1.1 {} OK\r\nContent-Type: text/event-stream\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\n\r\n",
                    status
                );
                stream.write_all(resp_head.as_bytes()).await?;
                stream.flush().await?;

                for event in events {
                    stream.write_all(event.as_bytes()).await?;
                    stream.flush().await?;
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            }
        }

        Ok(())
    }
}

impl Drop for MockUpstreamServer {
    fn drop(&mut self) {
        if let Some(handle) = self.server_handle.take() {
            handle.abort();
        }
    }
}
