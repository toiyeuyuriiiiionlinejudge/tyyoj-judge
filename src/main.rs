use std::path::PathBuf;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tracing::{error, info};
use tyyoj_shared::bridge::{decode_packet, encode_packet, read_packet_from_slice};

mod executors;
mod graders;
mod sandbox;

#[derive(serde::Serialize, serde::Deserialize)]
struct BridgeHandshake {
    name: String,
    key: String,
    problems: Vec<String>,
}

#[derive(serde::Serialize, serde::Deserialize)]
struct BridgeResponse {
    status: String,
    message: String,
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    tracing_subscriber::fmt::init();

    let bridge_host = std::env::var("TYYOJ_BRIDGE_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let bridge_port = std::env::var("TYYOJ_BRIDGE_PORT").unwrap_or_else(|_| "9999".into());
    let bridge_addr = format!("{}:{}", bridge_host, bridge_port);
    let judge_name = std::env::var("TYYOJ_JUDGE_NAME").unwrap_or_else(|_| "tyyoj-judge-1".into());
    let judge_key = std::env::var("TYYOJ_BRIDGE_AUTH_KEY").unwrap_or_else(|_| "tyyoj-default-key".into());

    info!("Starting TYYOJ Judge Daemon [{}] connecting to {}", judge_name, bridge_addr);

    loop {
        match TcpStream::connect(&bridge_addr).await {
            Ok(mut stream) => {
                info!("Connected to TYYOJ Backend Bridge!");

                let handshake = BridgeHandshake {
                    name: judge_name.clone(),
                    key: judge_key.clone(),
                    problems: vec!["aplusb".into(), "fibonacci".into()],
                };

                match encode_packet(&handshake) {
                    Ok(pkt) => {
                        if let Err(e) = stream.write_all(&pkt).await {
                            error!("Failed to send handshake: {}", e);
                            tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
                            continue;
                        }
                    }
                    Err(e) => {
                        error!("Failed to encode handshake: {}", e);
                        tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
                        continue;
                    }
                }

                let mut buf = vec![0u8; 65536];
                loop {
                    match stream.read(&mut buf).await {
                        Ok(0) => {
                            info!("Bridge connection closed by remote.");
                            break;
                        }
                        Ok(n) => {
                            if let Ok(Some((_len, payload))) = read_packet_from_slice(&buf[..n]) {
                                if let Ok(resp) = decode_packet::<BridgeResponse>(&payload) {
                                    info!("Bridge packet: {} - {}", resp.status, resp.message);
                                }
                            }
                        }
                        Err(e) => {
                            error!("Error reading from bridge: {}", e);
                            break;
                        }
                    }
                }
            }
            Err(e) => {
                info!("Bridge not reachable ({}), retrying in 3 seconds...", e);
            }
        }
        tokio::time::sleep(tokio::time::Duration::from_secs(3)).await;
    }
}
