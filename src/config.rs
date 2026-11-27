//! Runtime configuration parsed from CLI flags and environment variables.

use std::env;
use std::fmt;
use std::path::PathBuf;

use anyhow::{Context, Result, bail};

use crate::trojan::{HASH_LEN, hash_password};

/// How the Cloudflare Named Tunnel authenticates to the edge.
#[derive(Clone)]
pub enum TunnelAuth {
    /// Dashboard connector token (`cloudflared tunnel run --token <TOKEN>`).
    Token(String),
    /// Path to a `cloudflared` credentials JSON file.
    CredentialsFile(PathBuf),
}

impl fmt::Debug for TunnelAuth {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Token(_) => f.write_str("TunnelAuth::Token(<redacted>)"),
            Self::CredentialsFile(path) => f
                .debug_tuple("TunnelAuth::CredentialsFile")
                .field(path)
                .finish(),
        }
    }
}

/// Application configuration for `trojanflared`.
#[derive(Clone)]
pub struct Config {
    /// Cloudflare Named Tunnel credentials.
    pub tunnel_auth: TunnelAuth,
    /// Precomputed 56-byte lowercase hex SHA-224 hash of the Trojan password.
    pub password_hash: [u8; HASH_LEN],
    /// Expected WebSocket request path (always starts with `/`).
    pub ws_path: String,
    /// Optional Cloudflare edge region override.
    pub region: Option<String>,
    /// Optional edge IP version preference (`"4"`, `"6"`, or `"auto"`).
    pub edge_ip_version: Option<String>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("tunnel_auth", &self.tunnel_auth)
            .field("password_hash", &"<redacted>")
            .field("ws_path", &self.ws_path)
            .field("region", &self.region)
            .field("edge_ip_version", &self.edge_ip_version)
            .finish()
    }
}

/// Result of parsing CLI arguments.
pub enum CliAction {
    /// Run the daemon with the parsed configuration.
    Run(Config),
    /// Print help text and exit with code 0.
    Help,
}

/// Concise CLI usage help text.
pub const USAGE: &str = "\
Usage: trojanflared [OPTIONS]

Options:
  --token <TOKEN>              Cloudflare Tunnel connector token [env: TROJANFLARED_TOKEN]
  --credentials <PATH>         Cloudflare Tunnel credentials JSON [env: TROJANFLARED_CREDENTIALS]
  --password <PASSWORD>        Trojan password [env: TROJANFLARED_PASSWORD]
  --ws-path <PATH>             WebSocket path (default: \"/\") [env: TROJANFLARED_WS_PATH]
  --region <REGION>            Cloudflare edge region override [env: TROJANFLARED_REGION]
  --edge-ip-version <4|6|auto> Edge IP version preference [env: TROJANFLARED_EDGE_IP_VERSION]
  -h, --help                   Show this help message";

impl Config {
    /// Parses configuration from process arguments and environment variables.
    ///
    /// CLI flags take precedence over environment variables.
    pub fn from_env_and_args() -> Result<CliAction> {
        Self::parse(env::args().skip(1), |key| env::var(key).ok())
    }

    fn parse<I, F>(args: I, get_env: F) -> Result<CliAction>
    where
        I: IntoIterator<Item = String>,
        F: Fn(&str) -> Option<String>,
    {
        let mut token = get_env("TROJANFLARED_TOKEN").filter(|s| !s.is_empty());
        let mut credentials = get_env("TROJANFLARED_CREDENTIALS")
            .filter(|s| !s.is_empty())
            .map(PathBuf::from);
        let mut password = get_env("TROJANFLARED_PASSWORD").filter(|s| !s.is_empty());
        let mut ws_path = get_env("TROJANFLARED_WS_PATH").filter(|s| !s.is_empty());
        let mut region = get_env("TROJANFLARED_REGION").filter(|s| !s.is_empty());
        let mut edge_ip_version = get_env("TROJANFLARED_EDGE_IP_VERSION").filter(|s| !s.is_empty());

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "-h" | "--help" => return Ok(CliAction::Help),
                "--token" => {
                    token = Some(next_value(&mut iter, "--token")?);
                    credentials = None;
                }
                "--credentials" => {
                    credentials = Some(PathBuf::from(next_value(&mut iter, "--credentials")?));
                    token = None;
                }
                "--password" => {
                    password = Some(next_value(&mut iter, "--password")?);
                }
                "--ws-path" => {
                    ws_path = Some(next_value(&mut iter, "--ws-path")?);
                }
                "--region" => {
                    region = Some(next_value(&mut iter, "--region")?);
                }
                "--edge-ip-version" => {
                    edge_ip_version = Some(next_value(&mut iter, "--edge-ip-version")?);
                }
                other => bail!("unknown argument: {other}\n\n{USAGE}"),
            }
        }

        let tunnel_auth = match (credentials, token) {
            (Some(path), _) => TunnelAuth::CredentialsFile(path),
            (None, Some(tok)) => TunnelAuth::Token(tok),
            (None, None) => {
                bail!("missing tunnel credentials (--credentials or --token)\n\n{USAGE}")
            }
        };

        let password =
            password.with_context(|| format!("missing Trojan password (--password)\n\n{USAGE}"))?;
        let ws_path = normalize_ws_path(ws_path.as_deref().unwrap_or("/"));

        Ok(CliAction::Run(Self {
            tunnel_auth,
            password_hash: hash_password(&password),
            ws_path,
            region,
            edge_ip_version,
        }))
    }
}

fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
    iter.next()
        .with_context(|| format!("expected a value after {flag}"))
}

fn normalize_ws_path(path: &str) -> String {
    if path.is_empty() {
        "/".to_string()
    } else if path.starts_with('/') {
        path.to_string()
    } else {
        format!("/{path}")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_flags_and_normalizes_path() {
        let action = Config::parse(
            [
                "--token",
                "secret-token",
                "--password",
                "my-pass",
                "--ws-path",
                "trojan",
                "--edge-ip-version",
                "4",
            ]
            .into_iter()
            .map(String::from),
            |_| None,
        )
        .unwrap();

        let CliAction::Run(cfg) = action else {
            panic!("expected Run action");
        };
        assert_eq!(cfg.ws_path, "/trojan");
        assert_eq!(cfg.edge_ip_version.as_deref(), Some("4"));
        assert_eq!(cfg.password_hash, hash_password("my-pass"));
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("secret-token"));
        assert!(!debug.contains("my-pass"));
    }

    #[test]
    fn cli_credentials_overrides_env_token() {
        let action = Config::parse(
            ["--credentials", "/etc/trojanflared/creds.json"]
                .into_iter()
                .map(String::from),
            |k| match k {
                "TROJANFLARED_TOKEN" => Some("env-token".to_string()),
                "TROJANFLARED_PASSWORD" => Some("env-pass".to_string()),
                _ => None,
            },
        )
        .unwrap();

        let CliAction::Run(cfg) = action else {
            panic!("expected Run action");
        };
        assert!(matches!(cfg.tunnel_auth, TunnelAuth::CredentialsFile(_)));
        assert_eq!(cfg.ws_path, "/");
    }

    #[test]
    fn help_flag_returns_help_action() {
        let action = Config::parse(["--help".to_string()], |_| None).unwrap();
        assert!(matches!(action, CliAction::Help));
    }
}
