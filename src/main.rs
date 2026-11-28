//! Single-binary Cloudflare Tunnel + Trojan-over-WebSocket proxy for constrained OpenWrt routers.

mod config;
mod frame;
mod proxy;
mod session;
mod tls;
mod trojan;
mod udp;
mod upstream;

use std::sync::Arc;

use anyhow::{Context, Result};
use libcfd::{
    EdgeConnector, EdgeOptions, NamedTunnel, Origin, QuickTunnelOptions, RemoteConfiguration,
    Transport, Tunnel, create_quick_tunnel,
};
use tracing_subscriber::filter::LevelFilter;

use crate::config::{CliAction, Config, USAGE};
use crate::proxy::{FallbackHttpOrigin, TrojanWsOrigin};

const VERSION: &str = match option_env!("TROJANFLARED_VERSION") {
    Some(v) => v,
    None => env!("CARGO_PKG_VERSION"),
};

#[tokio::main(flavor = "current_thread")]
async fn main() -> Result<()> {
    init_tracing();

    let config = match Config::from_args()? {
        CliAction::Help => {
            println!("{USAGE}");
            return Ok(());
        }
        CliAction::Version => {
            println!("trojanflared {VERSION}");
            return Ok(());
        }
        CliAction::Run(config) => config,
    };

    tls::install_default_provider()?;
    tracing::info!("installed rustls CryptoProvider (TLS13_CHACHA20_POLY1305_SHA256 + X25519)");

    let tunnel = match &config.token {
        Some(token) => {
            let named_tunnel =
                NamedTunnel::from_token(token).context("failed to parse tunnel connector token")?;
            tracing::info!(
                tunnel_id = %named_tunnel.tunnel_identifier,
                "loaded Cloudflare Named Tunnel credentials"
            );
            Tunnel::named(named_tunnel)
        }
        None => {
            let quick_tunnel = create_quick_tunnel(&QuickTunnelOptions::default())
                .await
                .context("failed to create quick tunnel")?;
            tracing::info!(hostname = %quick_tunnel.hostname, "created quick tunnel");
            // Stdout carries only this line, so scripts can read the hostname from it.
            println!("{}", quick_tunnel.hostname);
            Tunnel::quick(quick_tunnel)
        }
    };

    let options = EdgeOptions {
        transport: Transport::H2,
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

    let origin =
        Origin::http(FallbackHttpOrigin).with_websocket(TrojanWsOrigin::new(config.password_hash));

    let connector = EdgeConnector::new(options);
    connector
        .run(tunnel, origin, shutdown_signal())
        .await
        .context("tunnel connector exited with error")?;

    tracing::info!("trojanflared shut down cleanly");
    Ok(())
}

fn init_tracing() {
    let level = std::env::var("RUST_LOG")
        .ok()
        .and_then(|value| value.parse::<LevelFilter>().ok())
        .unwrap_or(LevelFilter::INFO);
    tracing_subscriber::fmt()
        .with_max_level(level)
        .with_target(true)
        .with_writer(std::io::stderr)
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
