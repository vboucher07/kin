# Through web proxies and firewalls

Some networks only let HTTPS out: corporate and school networks, hotel Wi-Fi, networks behind an HTTP proxy. Kin's
UDP and TCP interfaces don't get through those, but a WebSocket over HTTPS does, because to the network it looks
like any web page keeping a connection open.

Kin has no WebSocket or TLS code of its own. A `stream` interface carries Kin's framing over another program's
input and output, and [websocat](https://github.com/vi/websocat) turns that into a WebSocket. On the server, an
ordinary web server terminates TLS and passes the connection on. Kin encrypts everything end to end already, so
TLS here only serves to look like normal HTTPS; it adds no protection that Kin relies on.

```text
node ── stream ── websocat ══ wss:// (HTTPS) ══ web server ── websocat ── unix socket ── relay
```

You need a relay with a public domain name and a web server on it. The examples use Caddy, which gets its
certificate from Let's Encrypt on its own; nginx works the same way.

## The relay

Give the relay's daemon a `stream` interface that listens on a Unix socket. Every connection to it is a peer. In
`/etc/kin/daemon.conf`:

```text
iface web stream rate=100M listen=/run/kin/web.sock
```

Run websocat as a service that accepts WebSocket connections on a local port and connects each one to that
socket. It has to be in the `kin` group to open the socket. `/etc/systemd/system/kin-websocket.service`:

```ini
[Unit]
Description=WebSocket bridge to Kin
After=kin.service
Requires=kin.service

[Service]
User=kin
Group=kin
ExecStart=/usr/local/bin/websocat --binary --exit-on-eof ws-l:127.0.0.1:8081 unix:/run/kin/web.sock
Restart=always

[Install]
WantedBy=multi-user.target
```

Then send one path of the web server to it. In the `Caddyfile`:

```text
relay.example.org {
	reverse_proxy /kin 127.0.0.1:8081
}
```

With nginx, the location needs the upgrade headers:

```nginx
location /kin {
    proxy_pass http://127.0.0.1:8081;
    proxy_http_version 1.1;
    proxy_set_header Upgrade $http_upgrade;
    proxy_set_header Connection "upgrade";
    proxy_read_timeout 1h;
}
```

## A node

On the node, a `stream` interface runs websocat as a client:

```text
iface web stream rate=100M -- websocat --binary wss://relay.example.org/kin
```

When websocat exits (the network dropped, the relay restarted), Kin starts it again after 1 s, doubling the wait
up to 30 s while it keeps failing. To go through an HTTP or SOCKS proxy, see websocat's documentation for its
proxy options.

`rate=` defaults to 10 Mbit/s on `stream` interfaces; set it to what the connection can carry.

## Checking it

`kin status` on the node lists the interface as `stream` with one peer once the WebSocket is up, and
`kin ping` to the relay's address goes through it. In a test with the relay and node on one machine (Caddy for
TLS, websocat on both ends), `kin bench` moved 200 MB at 118 MB/s with no loss.
