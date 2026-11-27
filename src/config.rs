//! Runtime configuration parsed from CLI arguments.

use std::env;
use std::fmt;

use anyhow::{Context, Result, bail};

use crate::trojan::{HASH_LEN, hash_password};

/// Application configuration for `trojanflared`.
#[derive(Clone)]
pub struct Config {
    /// Cloudflare Named Tunnel dashboard connector token.
    pub token: String,
    /// Precomputed 56-byte lowercase hex SHA-224 hash of the Trojan password.
    pub password_hash: [u8; HASH_LEN],
    /// Expected WebSocket request path (always starts with `/`).
    pub ws_path: String,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("token", &"<redacted>")
            .field("password_hash", &"<redacted>")
            .field("ws_path", &self.ws_path)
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
Usage: trojanflared --token <TOKEN> --password <PASSWORD> [--ws-path <PATH>]

Options:
  --token <TOKEN>        Cloudflare Tunnel connector token
  --password <PASSWORD>  Trojan password
  --ws-path <PATH>       WebSocket path (default: \"/\")
  -h, --help             Show this help message";

impl Config {
    /// Parses configuration from process CLI arguments.
    pub fn from_args() -> Result<CliAction> {
        Self::parse(env::args().skip(1))
    }

    fn parse<I>(args: I) -> Result<CliAction>
    where
        I: IntoIterator<Item = String>,
    {
        let mut token = None;
        let mut password = None;
        let mut ws_path = None;

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "-h" | "--help" => return Ok(CliAction::Help),
                "--token" => token = Some(next_value(&mut iter, "--token")?),
                "--password" => password = Some(next_value(&mut iter, "--password")?),
                "--ws-path" => ws_path = Some(next_value(&mut iter, "--ws-path")?),
                other => bail!("unknown argument: {other}\n\n{USAGE}"),
            }
        }

        let token = token.with_context(|| format!("missing --token\n\n{USAGE}"))?;
        let password = password.with_context(|| format!("missing --password\n\n{USAGE}"))?;
        let ws_path = normalize_ws_path(ws_path.as_deref().unwrap_or("/"));

        Ok(CliAction::Run(Self {
            token,
            password_hash: hash_password(&password),
            ws_path,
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
            ]
            .into_iter()
            .map(String::from),
        )
        .unwrap();

        let CliAction::Run(cfg) = action else {
            panic!("expected Run action");
        };
        assert_eq!(cfg.token, "secret-token");
        assert_eq!(cfg.ws_path, "/trojan");
        assert_eq!(cfg.password_hash, hash_password("my-pass"));
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("secret-token"));
        assert!(!debug.contains("my-pass"));
    }

    #[test]
    fn defaults_ws_path_to_root() {
        let action = Config::parse(
            ["--token", "tok", "--password", "pw"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();

        let CliAction::Run(cfg) = action else {
            panic!("expected Run action");
        };
        assert_eq!(cfg.ws_path, "/");
    }

    #[test]
    fn help_flag_returns_help_action() {
        let action = Config::parse(["--help".to_string()]).unwrap();
        assert!(matches!(action, CliAction::Help));
    }
}
