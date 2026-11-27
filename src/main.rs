//! Single-binary Cloudflare Tunnel + Trojan-over-WebSocket proxy for constrained OpenWrt routers.

mod config;
mod proxy;
mod tls;
mod trojan;

use std::sync::Arc;

use anyhow::{Context, Result};
use libcfd::{
    EdgeConnector, EdgeOptions, NamedTunnel, Origin, RemoteConfiguration, Transport, Tunnel,
};
use tracing_subscriber::EnvFilter;

use crate::config::{CliAction, Config, TunnelAuth, USAGE};
use crate::proxy::{FallbackHttpOrigin, TrojanWsOrigin};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    init_tracing();

    let config = match Config::from_env_and_args()? {
        CliAction::Help => {
            println!("{USAGE}");
            return Ok(());
        }
        CliAction::Run(config) => config,
    };

    tls::install_default_provider()?;
    tracing::info!(
        ws_path = %config.ws_path,
        "installed rustls CryptoProvider (TLS13_CHACHA20_POLY1305_SHA256 + X25519)"
    );

    let named_tunnel = match &config.tunnel_auth {
        TunnelAuth::CredentialsFile(path) => NamedTunnel::from_credentials_file(path)
            .with_context(|| {
                format!("failed to load tunnel credentials from {}", path.display())
            })?,
        TunnelAuth::Token(token) => {
            NamedTunnel::from_token(token).context("failed to parse tunnel connector token")?
        }
    };
    tracing::info!(
        tunnel_id = %named_tunnel.tunnel_identifier,
        "loaded Cloudflare Named Tunnel credentials"
    );

    let options = EdgeOptions {
        transport: Transport::H2,
        region: config.region,
        edge_ip_version: config.edge_ip_version,
        on_connected: Some(Arc::new(|| {
            tracing::info!("registered H2 tunnel connection with Cloudflare edge");
        })),
        on_remote_configuration: Some(Arc::new(|remote: RemoteConfiguration| {
            tracing::info!(
                version = remote.version,
                hostnames = ?remote.hostnames,
                "received remote tunnel configuration"
            );
        })),
        ..EdgeOptions::default()
    };

    let origin = Origin::http(FallbackHttpOrigin)
        .with_websocket(TrojanWsOrigin::new(config.ws_path, config.password_hash));

    let connector = EdgeConnector::new(options);
    connector
        .run(Tunnel::named(named_tunnel), origin, shutdown_signal())
        .await
        .context("tunnel connector exited with error")?;

    tracing::info!("trojanflared shut down cleanly");
    Ok(())
}

fn init_tracing() {
    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| EnvFilter::new("info"));
    tracing_subscriber::fmt()
        .with_env_filter(filter)
        .with_target(true)
        .init();
}

async fn shutdown_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        match signal(SignalKind::terminate()) {
            Ok(mut sigterm) => {
                tokio::select! {
                    _ = tokio::signal::ctrl_c() => tracing::info!("received SIGINT, shutting down"),
                    _ = sigterm.recv() => tracing::info!("received SIGTERM, shutting down"),
                }
            }
            Err(err) => {
                tracing::warn!(error = %err, "failed to register SIGTERM handler; falling back to Ctrl-C");
                let _ = tokio::signal::ctrl_c().await;
                tracing::info!("received SIGINT, shutting down");
            }
        }
    }

    #[cfg(not(unix))]
    {
        let _ = tokio::signal::ctrl_c().await;
        tracing::info!("received Ctrl-C, shutting down");
    }
}
