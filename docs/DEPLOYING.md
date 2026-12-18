# rootpass: running rootpassd

The project's test server is **`https://pass.56k.guru`**, run by the owner on the remote crossbox. It is the default
server in the extension. It holds ciphertext only ([SRV-1]), but rootpass is unreviewed: test data only until the
external review (PLAN.md phase 7).

`rootpassd` speaks plain HTTP/1.1 on a loopback port and needs a TLS proxy in front of it (THREAT_MODEL.md AR-P11). The
origin it is configured with is part of every sign-in ([SRV-5]) and proof ([SRV-3]); changing it signs every device out
and makes them register again.

## Build

```bash
cargo build --release -p rootpass-server      # target/release/rootpassd
```

## Service (systemd)

```ini
# /etc/systemd/system/rootpassd.service
[Unit]
Description=rootpass sync server
After=network.target

[Service]
Environment=ROOTPASSD_URL=https://pass.56k.guru
Environment=ROOTPASSD_PORT=8788
Environment=ROOTPASSD_DATA=/var/lib/rootpassd/state.json
Environment=ROOTPASSD_TRUST_PROXY=1
ExecStart=/usr/local/bin/rootpassd
DynamicUser=yes
StateDirectory=rootpassd
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
Restart=on-failure

[Install]
WantedBy=multi-user.target
```

`ROOTPASSD_DATA` is rewritten whole and atomically on every change; back it up like any database. It holds rootcard
logs, device public keys and ciphertext, no secrets. Sessions live in memory: a restart signs devices out, and they sign
in again with their device key on the next sync.

## TLS proxy (Caddy)

```caddyfile
pass.56k.guru {
	reverse_proxy 127.0.0.1:8788 {
		header_up X-Forwarded-For {remote_host}
	}
	request_body {
		max_size 8MB
	}
	log {
		output discard
	}
}
```

Request bodies are never logged ([SRV-10]); the proxy should not log them either. `ROOTPASSD_TRUST_PROXY=1` is safe only
when the port is reachable from the proxy alone (the default listen address is 127.0.0.1).

## Checks after a deploy

```bash
curl -s -X POST https://pass.56k.guru/v0/challenge -d '{"account":"<a rootcard account id>"}'   # {"challenge":…,"expires":…}
curl -s -o /dev/null -w '%{http_code}\n' https://pass.56k.guru/v0/stores                       # 401
```
