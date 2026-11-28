# trojanflared

A single-binary Rust [Cloudflare Tunnel](https://developers.cloudflare.com/cloudflare-one/connections/connect-networks/) client with a built-in **Trojan-over-WebSocket** TCP and UDP proxy, designed for resource-constrained OpenWrt routers (such as the Xiaomi R3Gv2 / MT7621A with 128 MB RAM and 16 MB flash).

It embeds [`libcfd`](https://github.com/PeronGH/libcfd) over a single HTTP/2 edge connection with `rustls` locked to `TLS13_CHACHA20_POLY1305_SHA256` and `X25519`, and terminates WebSocket framing and Trojan SHA-224 authentication in-process, relaying directly between the edge stream and the target sockets without loopback proxying (~1.9 MiB static binary on the R3Gv2, a few MiB of RSS).

## Usage

1. In the Cloudflare Zero Trust Dashboard, create a Cloudflared tunnel and copy its connector token (`cloudflared service install <TOKEN>`).
2. Add a Public Hostname (for example, `proxy.example.com`) pointing to any placeholder HTTP service URL such as `http://localhost:8080` (requests are handled in-process and never dialed to port 8080).
3. Download a release binary from [GitHub Releases](https://github.com/PeronGH/trojanflared/releases) (use `trojanflared-linux-mipsel-r3gv2` for MT7621A / R3Gv2 OpenWrt) or build from source with `cargo build --release`.

```text
Usage: trojanflared --password <PASSWORD> [--token <TOKEN>] [--edge-ip-version <VERSION>]

Options:
  --password <PASSWORD>        Trojan password
  --token <TOKEN>              Cloudflare Tunnel connector token; without it, a temporary
                               trycloudflare.com tunnel is created and its hostname printed
  --edge-ip-version <VERSION>  Edge IP family: auto (race IPv6 and IPv4), 4, or 6 [default: auto]
  -V, --version                Show version
  -h, --help                   Show this help message
```

Without `--token`, steps 1 and 2 are unnecessary: trojanflared creates a temporary [quick tunnel](https://developers.cloudflare.com/tunnel/get-started/quick-tunnels/) and prints its `trycloudflare.com` hostname, which changes on every start, as the only line on stdout. Logs go to stderr.

Set `RUST_LOG` to a single level (`error`, `warn`, `info`, `debug`, `trace`, or `off`; default: `info`). Use `RUST_LOG=debug` to inspect the negotiated TLS cipher suite. The R3Gv2 build is size-optimized to abort on panic without printing a message.

## Minimal Example

Start `trojanflared`:

```sh
trojanflared --token "<CLOUDFLARE_TUNNEL_TOKEN>" --password "<TROJAN_PASSWORD>"
```

Configure a `sing-box` client outbound (standard Trojan-over-WSS, without `max_early_data`). UDP uses Trojan `UDP ASSOCIATE` and needs no extra client settings; an association closes after 60 seconds without packets.

```json
{
  "type": "trojan",
  "tag": "trojan-out",
  "server": "proxy.example.com",
  "server_port": 443,
  "password": "<TROJAN_PASSWORD>",
  "tls": {
    "enabled": true,
    "server_name": "proxy.example.com"
  },
  "transport": {
    "type": "ws",
    "path": "/"
  }
}
```
