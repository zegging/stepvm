//! HTTP/1.1 client helpers over Unix Domain Sockets (Firecracker API UDS and `virtio-vsock` muxer UDS)
//! plus RFC 4648 Base64 encoding/decoding without extra crate dependencies.

use std::path::Path;
use std::time::{Duration, Instant};

use anyhow::{anyhow, bail, Context, Result};
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::UnixStream;
use tokio::time::timeout;

/// Perform an HTTP/1.1 JSON request over a local Unix Domain Socket (`Connection: close`).
pub async fn uds_http_json(
    sock_path: &Path,
    method: &str,
    path: &str,
    body: Option<&Value>,
    req_timeout: Duration,
) -> Result<(u16, Value)> {
    timeout(req_timeout, async {
        let mut stream = UnixStream::connect(sock_path)
            .await
            .with_context(|| format!("connect UDS {}", sock_path.display()))?;
        exchange_http_over_stream(&mut stream, method, path, body).await
    })
    .await
    .with_context(|| format!("UDS HTTP {method} {path} timed out on {}", sock_path.display()))?
}

/// Perform an HTTP/1.1 JSON request to Guest `envd` through Firecracker's host `virtio-vsock` UDS
/// (`CONNECT <port>\n` -> `OK <host_port>\n` -> HTTP/1.1 `Connection: close`).
pub async fn vsock_http_json(
    vsock_uds_path: &Path,
    guest_port: u32,
    method: &str,
    path: &str,
    body: Option<&Value>,
    req_timeout: Duration,
) -> Result<(u16, Value)> {
    timeout(req_timeout, async {
        let mut stream = UnixStream::connect(vsock_uds_path)
            .await
            .with_context(|| format!("connect vsock UDS {}", vsock_uds_path.display()))?;

        let connect_cmd = format!("CONNECT {guest_port}\n");
        stream.write_all(connect_cmd.as_bytes()).await?;
        stream.flush().await?;

        let mut ack_bytes = Vec::with_capacity(32);
        let mut b = [0u8; 1];
        while ack_bytes.len() < 128 {
            let n = stream.read(&mut b).await?;
            if n == 0 {
                break;
            }
            ack_bytes.push(b[0]);
            if b[0] == b'\n' {
                break;
            }
        }
        let ack_line = String::from_utf8_lossy(&ack_bytes);
        if !ack_line.starts_with("OK ") {
            bail!(
                "vsock CONNECT {guest_port} rejected on {}: {:?}",
                vsock_uds_path.display(),
                ack_line.trim()
            );
        }

        exchange_http_over_stream(&mut stream, method, path, body).await
    })
    .await
    .with_context(|| format!("vsock HTTP {method} {path} timed out"))?
}

/// Poll Guest `envd` `GET /health` over `virtio-vsock` until ready.
pub async fn wait_for_envd_ready(
    vsock_uds_path: &Path,
    guest_port: u32,
    max_wait: Duration,
) -> Result<()> {
    let deadline = Instant::now() + max_wait;
    let mut last_err = String::from("not attempted");
    while Instant::now() < deadline {
        if vsock_uds_path.exists() {
            match vsock_http_json(
                vsock_uds_path,
                guest_port,
                "GET",
                "/health",
                None,
                Duration::from_millis(800),
            )
            .await
            {
                Ok((status, _)) if (200..300).contains(&status) => return Ok(()),
                Ok((status, val)) => last_err = format!("HTTP {status}: {val}"),
                Err(e) => last_err = e.to_string(),
            }
        }
        tokio::time::sleep(Duration::from_millis(15)).await;
    }
    bail!(
        "Guest envd did not become ready on {} within {:?} (last: {last_err})",
        vsock_uds_path.display(),
        max_wait
    )
}

async fn exchange_http_over_stream(
    stream: &mut UnixStream,
    method: &str,
    path: &str,
    body: Option<&Value>,
) -> Result<(u16, Value)> {
    let payload = match body {
        Some(v) => serde_json::to_vec(v)?,
        None => Vec::new(),
    };

    let req_head = if body.is_some() {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            payload.len()
        )
    } else {
        format!(
            "{method} {path} HTTP/1.1\r\nHost: localhost\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
        )
    };

    stream.write_all(req_head.as_bytes()).await?;
    if !payload.is_empty() {
        stream.write_all(&payload).await?;
    }
    stream.flush().await?;

    let mut raw = Vec::with_capacity(4096);
    let mut chunk = [0u8; 2048];
    let hdr_end = loop {
        let n = stream.read(&mut chunk).await?;
        if n == 0 {
            bail!(
                "unexpected EOF before HTTP response headers on {method} {path}: {:?}",
                String::from_utf8_lossy(&raw)
            );
        }
        raw.extend_from_slice(&chunk[..n]);
        if let Some(pos) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
            break pos;
        }
    };

    let head_str = std::str::from_utf8(&raw[..hdr_end]).context("non-UTF8 HTTP response headers")?;
    let mut lines = head_str.split("\r\n");
    let status_line = lines.next().ok_or_else(|| anyhow!("empty HTTP status line"))?;
    let mut parts = status_line.split_whitespace();
    let _http_ver = parts.next();
    let status: u16 = parts
        .next()
        .ok_or_else(|| anyhow!("missing HTTP status code in {status_line:?}"))?
        .parse()?;

    let mut content_len: Option<usize> = None;
    let mut is_chunked = false;
    for h in lines {
        if let Some((k, v)) = h.split_once(':') {
            if k.trim().eq_ignore_ascii_case("content-length") {
                content_len = Some(v.trim().parse().unwrap_or(0));
            } else if k.trim().eq_ignore_ascii_case("transfer-encoding")
                && v.to_ascii_lowercase().contains("chunked")
            {
                is_chunked = true;
            }
        }
    }

    let body_start = hdr_end + 4;
    let decoded_body = if status == 204 || status == 304 || (100..200).contains(&status) {
        Vec::new()
    } else if let Some(clen) = content_len {
        let target_total = body_start + clen;
        while raw.len() < target_total {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        let end = target_total.min(raw.len());
        raw[body_start..end].to_vec()
    } else if is_chunked {
        while !chunked_stream_complete(&raw[body_start..]) {
            let n = stream.read(&mut chunk).await?;
            if n == 0 {
                break;
            }
            raw.extend_from_slice(&chunk[..n]);
        }
        decode_chunked(&raw[body_start..])?
    } else {
        stream.read_to_end(&mut raw).await?;
        raw[body_start..].to_vec()
    };

    let trimmed = String::from_utf8_lossy(&decoded_body);
    let t = trimmed.trim();
    if t.is_empty() {
        Ok((status, json!({})))
    } else {
        match serde_json::from_str::<Value>(t) {
            Ok(v) => Ok((status, v)),
            Err(_) => Ok((status, json!({ "raw": t }))),
        }
    }
}

fn chunked_stream_complete(body: &[u8]) -> bool {
    body.ends_with(b"0\r\n\r\n") || body.windows(7).any(|w| w == b"\r\n0\r\n\r\n")
}

fn decode_chunked(mut src: &[u8]) -> Result<Vec<u8>> {
    let mut out = Vec::new();
    while !src.is_empty() {
        let Some(crlf) = src.windows(2).position(|w| w == b"\r\n") else {
            break;
        };
        let size_hex = std::str::from_utf8(&src[..crlf])?
            .split(';')
            .next()
            .unwrap_or("0")
            .trim();
        let chunk_len = usize::from_str_radix(size_hex, 16)?;
        src = &src[crlf + 2..];
        if chunk_len == 0 {
            break;
        }
        if src.len() < chunk_len + 2 {
            bail!("truncated HTTP chunked body");
        }
        out.extend_from_slice(&src[..chunk_len]);
        src = &src[chunk_len + 2..];
    }
    Ok(out)
}

const B64_TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

pub fn base64_encode(input: &[u8]) -> String {
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = chunk[0] as u32;
        let b1 = if chunk.len() > 1 { chunk[1] as u32 } else { 0 };
        let b2 = if chunk.len() > 2 { chunk[2] as u32 } else { 0 };
        let triple = (b0 << 16) | (b1 << 8) | b2;

        out.push(B64_TABLE[((triple >> 18) & 0x3f) as usize] as char);
        out.push(B64_TABLE[((triple >> 12) & 0x3f) as usize] as char);
        if chunk.len() > 1 {
            out.push(B64_TABLE[((triple >> 6) & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
        if chunk.len() > 2 {
            out.push(B64_TABLE[(triple & 0x3f) as usize] as char);
        } else {
            out.push('=');
        }
    }
    out
}

pub fn base64_decode(input: &str) -> Result<Vec<u8>> {
    let mut lookup = [255u8; 256];
    for (i, &c) in B64_TABLE.iter().enumerate() {
        lookup[c as usize] = i as u8;
    }

    let clean: Vec<u8> = input
        .bytes()
        .filter(|b| !b.is_ascii_whitespace())
        .collect();
    if !clean.len().is_multiple_of(4) {
        bail!("invalid base64 length");
    }

    let mut out = Vec::with_capacity((clean.len() / 4) * 3);
    for quad in clean.as_chunks::<4>().0 {
        let v0 = lookup[quad[0] as usize];
        let v1 = lookup[quad[1] as usize];
        let v2 = if quad[2] == b'=' { 0 } else { lookup[quad[2] as usize] };
        let v3 = if quad[3] == b'=' { 0 } else { lookup[quad[3] as usize] };
        if v0 == 255 || v1 == 255 || v2 == 255 || v3 == 255 {
            bail!("invalid base64 character");
        }
        let triple = ((v0 as u32) << 18) | ((v1 as u32) << 12) | ((v2 as u32) << 6) | (v3 as u32);
        out.push(((triple >> 16) & 0xff) as u8);
        if quad[2] != b'=' {
            out.push(((triple >> 8) & 0xff) as u8);
        }
        if quad[3] != b'=' {
            out.push((triple & 0xff) as u8);
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_base64_roundtrip() {
        for sample in [b"".as_slice(), b"a", b"ab", b"abc", b"hello stepvm 0123456789!"] {
            let enc = base64_encode(sample);
            let dec = base64_decode(&enc).unwrap();
            assert_eq!(dec, sample);
        }
    }
}
