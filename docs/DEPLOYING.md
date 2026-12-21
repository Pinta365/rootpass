# rootpass: running rootpassd

The project's official server is **`https://pass.56k.guru`**, run by the owner on the remote crossbox. It is the
default server in both clients and anyone may sync through it, so running your own server is optional. It allows
master-password identities ([SRV-20]). It holds ciphertext only ([SRV-1]), but rootpass is unreviewed: test data only
until the external review (issue #4). A user moves from one server to another under Sync, *Move to another server* ([CLI-14]).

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
Environment=ROOTPASSD_DATA=/var/lib/rootpassd/
Environment=ROOTPASSD_TRUST_PROXY=1
# Quotas per identity ([SRV-10]); these are the defaults.
# Allow identities with a master password instead of rootcard ([SRV-20]). Off by default.
#Environment=ROOTPASSD_PASSWORD_ACCOUNTS=1
#Environment=ROOTPASSD_MAX_STORES=16
#Environment=ROOTPASSD_MAX_MIB=64
# Sign-in requests per client address and minute ([SRV-10]); the default.
#Environment=ROOTPASSD_RATE_LIMIT=30
# Optional, for direct sync between networks ([SRV-18]): STUN and TURN servers as a JSON array.
#Environment=ROOTPASSD_ICE=[{"urls":"stun:turn.example.com:3478"},{"urls":"turn:turn.example.com:3478","username":"rootpass","credential":"…"}]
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

`ROOTPASSD_DATA` ending in `/` (or naming an existing directory) keeps one file per identity, `<account id>.json`; a
change rewrites only that identity's file, atomically and synced to disk, and forgetting an identity deletes its file
([SRV-19]). Any other path is a single state file rewritten whole on every change, which suits only small servers. To
move from a single file, stop rootpassd, run `rootpassd split <state file> <new empty directory>`, point
`ROOTPASSD_DATA` at the directory (with a trailing `/`) and start it again. Back the directory up like any database. The server keeps only each store's current head and its records: a deleted
item or store is gone from it at once (SPEC §17 question 5), so users restore mistakes from an export or another
device, not from the server.
It holds rootcard logs, device public keys and ciphertext, no secrets. Sessions live in memory: a restart signs devices out, and they sign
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
when the port is reachable from the proxy alone (the default listen address is 127.0.0.1). rootpassd then takes the
client address from the last element of `X-Forwarded-For`, the one the proxy added, so a proxy that appends
(nginx's `$proxy_add_x_forwarded_for`) works as well as one that replaces the header, as Caddy does above. It must be
exactly one proxy: behind two, the last element is the first proxy's address and every client shares one rate limit.

**Direct sync** ([SRV-16]–[SRV-18]): an identity that chooses `direct` keeps no store here; the server only queues
signals in memory for 60 s. Without `ROOTPASSD_ICE`, two devices connect only when they reach each other directly (the
same network). For devices on different networks, run a STUN/TURN server such as coturn and list it in
`ROOTPASSD_ICE` (in a systemd unit, quote the whole assignment). The list, TURN credentials included, is given only to
signed-in devices; a TURN server relays DTLS-encrypted traffic it cannot read.

## Checks after a deploy

```bash
curl -s -X POST https://pass.56k.guru/v0/challenge -d '{"account":"<a rootcard account id>"}'   # {"challenge":…,"expires":…}
curl -s -o /dev/null -w '%{http_code}\n' https://pass.56k.guru/v0/stores                       # 401
```
