# Teleport node connection

A `teleport` connection lets a bunker run a stock Teleport SSH node that joins one cluster, so
people reach the bunker through Teleport. The Perimeter keeps the cluster's join token; the bunker
is configured with the connection's placeholder instead. The Perimeter lets the node do only what a
node needs, and refuses every other use of the proxy.

Only the join is decrypted. Afterwards the node holds its own host certificates in its data
directory, and its reverse tunnel passes through untouched: the Perimeter does not see or decide the
sessions people open over it. Teleport's roles and audit log govern those.

## Setup

```toml
[connections.teleport]
preset = "teleport"
teleport = { proxy = "teleport.example.com:443" }
```

`proxy` is the cluster's public proxy address as `host[:port]`, 443 by default, with TLS routing
(one port for every protocol). It must be a hostname: a client sends no server name for an IP. The
connection's one secret is `token`, a node join token from `tctl tokens add --type=node`. The
connection claims exactly the proxy's host and port, and lists the token's placeholder and the
proxy as `host:port` to bunkers.

## Streams

Each stream to the proxy is decided by its TLS ClientHello, before anything is sent upstream. The
server name must be the proxy host. Then:

| ALPN offered | Action | Treatment |
| --- | --- | --- |
| `teleport-proxy-grpc` (with `h2`) | `join` | Terminated with the Perimeter's certificate and relayed as below |
| none, or only `h2` and/or `http/1.1` | `discover` | Terminated; only `GET /webapi/find` and `GET /webapi/ping` are relayed |
| only `teleport-reversetunnelv2` and/or `teleport-reversetunnel` | `tunnel` | Relayed byte for byte, ClientHello included |
| anything else | none | Refused |

Everything else is refused, including `teleport-proxy-ssh`, database, Kubernetes, and application
protocols, and every other web API path. Upstream TLS is verified against the system roots with the
proxy host as server name. An ALPN connection upgrade (an L7 load balancer in front of the proxy)
is not supported.

### Join

The stream must carry exactly one request, `POST /teleport.join.v1.JoinService/Join`, with gRPC
messages that are uncompressed and at most 64 KiB. The Perimeter reads each client message before
sending it on:

1. The first must be a `JoinRequest` holding only `client_init` (field 1). Its `token_name`
   (field 2) must equal the placeholder, compared in constant time. `join_method` (1) must be
   absent or `token`. `system_role` (3) must be `Instance`. `forwarded_by_proxy` (4) must be false,
   and `proxy_supplied_parameters` (5) must be absent. `host_name` (6), sent since v18.11, is the
   node name. No other field may be present, and none twice.
2. The `join` event is decided before the message is sent, naming the node when `host_name` was
   present. While it holds, the Perimeter replaces `token_name` with the token and sends the
   re-framed message. The token is the first message's secret and the server answers only once it
   has it, so a node that sends no `host_name` is decided without a name.
3. Each later message must be `token_init` (2) with an empty `secret`, or `giving_up` (6). When the
   join named a node, `token_init`'s `client_params.host_params.host_name` must be that name.

Any other message, field, or path ends the stream. Responses and trailers pass back unchanged. The
real token never reaches the bunker: it appears only in the message the Perimeter sends upstream.

## Facts

Each event's `details.teleport` holds `kind` (`join`, `discover`, or `tunnel`), `proxy`, and, by
kind, `role` and the `node` when known, the `path`, or the `alpn` offered. A join's parameters are
`{"node": name}` when the node sent its name, and empty otherwise.

## Bunker

The bunker toolchain ships `teleport`. `sudo perimeter teleport-node [CONNECTION]` writes
`/etc/teleport.yaml` for an SSH-only node with `proxy_server` set to the connection's proxy,
`join_params` set to the token method with the placeholder, and the bunker's hostname as node name.
It then starts `teleport-node.service`, which runs only when that file exists. `/etc` and
`/var/lib/teleport` persist on the bunker's disk, so the node rejoins nothing after a restart.
