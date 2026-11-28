//! Runtime configuration parsed from CLI arguments.

use std::env;
use std::fmt;

use anyhow::{Context, Result, bail};

use crate::trojan::{HASH_LEN, hash_password};

/// Application configuration for `trojanflared`.
#[derive(Clone)]
pub struct Config {
    /// Cloudflare Named Tunnel dashboard connector token; `None` requests a quick tunnel.
    pub token: Option<String>,
    /// Precomputed 56-byte lowercase hex SHA-224 hash of the Trojan password.
    pub password_hash: [u8; HASH_LEN],
    /// Edge IP family restriction (`"4"` or `"6"`); `None` races both families.
    pub edge_ip_version: Option<String>,
}

impl fmt::Debug for Config {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Config")
            .field("token", &"<redacted>")
            .field("password_hash", &"<redacted>")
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
    /// Print version string and exit with code 0.
    Version,
}

/// Concise CLI usage help text.
pub const USAGE: &str = "\
Usage: trojanflared --password <PASSWORD> [--token <TOKEN>] [--edge-ip-version <VERSION>]

Options:
  --password <PASSWORD>        Trojan password
  --token <TOKEN>              Cloudflare Tunnel connector token; without it, a temporary
                               trycloudflare.com tunnel is created and its hostname printed
  --edge-ip-version <VERSION>  Edge IP family: auto (race IPv6 and IPv4), 4, or 6 [default: auto]
  -V, --version                Show version
  -h, --help                   Show this help message";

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
        let mut edge_ip_version = None;

        let mut iter = args.into_iter();
        while let Some(arg) = iter.next() {
            match arg.as_str() {
                "-h" | "--help" => return Ok(CliAction::Help),
                "-V" | "--version" => return Ok(CliAction::Version),
                "--token" => token = Some(next_value(&mut iter, "--token")?),
                "--password" => password = Some(next_value(&mut iter, "--password")?),
                "--edge-ip-version" => {
                    edge_ip_version = match next_value(&mut iter, "--edge-ip-version")?.as_str() {
                        "auto" => None,
                        version @ ("4" | "6") => Some(version.to_string()),
                        other => bail!("invalid --edge-ip-version: {other}\n\n{USAGE}"),
                    };
                }
                other => bail!("unknown argument: {other}\n\n{USAGE}"),
            }
        }

        let password = password.with_context(|| format!("missing --password\n\n{USAGE}"))?;

        Ok(CliAction::Run(Self {
            token,
            password_hash: hash_password(&password),
            edge_ip_version,
        }))
    }
}

fn next_value(iter: &mut impl Iterator<Item = String>, flag: &str) -> Result<String> {
    iter.next()
        .with_context(|| format!("expected a value after {flag}"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_cli_flags_and_redacts_secrets() {
        let action = Config::parse(
            ["--token", "secret-token", "--password", "my-pass"]
                .into_iter()
                .map(String::from),
        )
        .unwrap();

        let CliAction::Run(cfg) = action else {
            panic!("expected Run action");
        };
        assert_eq!(cfg.token.as_deref(), Some("secret-token"));
        assert_eq!(cfg.password_hash, hash_password("my-pass"));
        let debug = format!("{cfg:?}");
        assert!(!debug.contains("secret-token"));
        assert!(!debug.contains("my-pass"));
    }

    #[test]
    fn parses_optional_token_and_edge_ip_version() {
        let parse = |version: &str| {
            let args = [
                "--token",
                "t",
                "--password",
                "p",
                "--edge-ip-version",
                version,
            ];
            Config::parse(args.into_iter().map(String::from))
        };
        let version = |action| match action {
            CliAction::Run(config) => config.edge_ip_version,
            _ => panic!("expected Run action"),
        };
        let without_token = Config::parse(["--password", "p"].map(String::from)).unwrap();
        assert!(matches!(
            without_token,
            CliAction::Run(Config { token: None, .. })
        ));

        assert_eq!(version(parse("auto").unwrap()), None);
        assert_eq!(version(parse("4").unwrap()), Some("4".to_string()));
        assert_eq!(version(parse("6").unwrap()), Some("6".to_string()));
        assert!(parse("5").is_err());
    }

    #[test]
    fn help_and_version_flags_return_expected_actions() {
        assert!(matches!(
            Config::parse(["--help".to_string()]).unwrap(),
            CliAction::Help
        ));
        assert!(matches!(
            Config::parse(["--version".to_string()]).unwrap(),
            CliAction::Version
        ));
        assert!(matches!(
            Config::parse(["-V".to_string()]).unwrap(),
            CliAction::Version
        ));
    }
}
