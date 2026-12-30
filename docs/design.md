<div align="center">

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/banner-dark.svg" />
  <img src="assets/banner-light.svg" alt="Tectonic: WireGuard across many short-lived TLS lanes. Fast, unordered, and unremarkable on the wire." width="100%" />
</picture>

<h3>Design methodology</h3>

![Status](https://img.shields.io/badge/status-beta-C3562B?style=flat-square)
[![License](https://img.shields.io/badge/license-GPL--3.0-434C59?style=flat-square)](../LICENSE)
![Language](https://img.shields.io/badge/language-Go-434C59?style=flat-square)
![Platforms](https://img.shields.io/badge/platforms-desktop%20%7C%20Android%20%7C%20iOS-434C59?style=flat-square)

[How it works](#3-how-it-works) · [Authentication](#5-authentication) · [Lanes](#7-lanes-and-the-scheduler) · [SNI modes](#9-sni-modes) · [Threat model](#11-threat-model) · [Milestones](#15-milestones)

</div>

---

> [!NOTE]
> **Status: beta.** What this describes is built and covered by tests, including an in-process end-to-end run with real WireGuard. The PangeaVPN client carries it as a beta transport that automatic mode tries last, because it hasn't been field-tested at scale yet. The numbers under [Measuring speed](#13-measuring-speed) are targets; [`bench/RESULTS.md`](../bench/RESULTS.md) and [`bench/recent.md`](../bench/recent.md) show which of them it meets in the lab. Shaping profiles recorded from real Chrome sessions (milestone M5) are still to come.

Tectonic carries WireGuard over a small pool of short-lived TLS 1.3 connections called **lanes**. Packets travel across the lanes independently and are put back in order as they arrive. Each lane has its own congestion window, so a loss slows one lane and the others keep their pace. To anyone watching the network, each lane is Chrome loading an ordinary website.

It's written in Go and shares one codebase between client and server. The client links it into the PangeaVPN daemon on desktop, Android and iOS, and the server runs on the VPN nodes.

## Contents

1. [Goals and non-goals](#1-goals-and-non-goals)
2. [What makes it different](#2-what-makes-it-different)
3. [How it works](#3-how-it-works)
4. [Connecting, step by step](#4-connecting-step-by-step)
5. [Authentication](#5-authentication)
6. [Wire format](#6-wire-format)
7. [Lanes and the scheduler](#7-lanes-and-the-scheduler)
8. [Traffic shaping](#8-traffic-shaping)
9. [SNI modes](#9-sni-modes)
10. [Carriers](#10-carriers)
11. [Threat model](#11-threat-model)
12. [Compared with existing protocols](#12-compared-with-existing-protocols)
13. [Measuring speed](#13-measuring-speed)
14. [Code layout](#14-code-layout)
15. [Milestones](#15-milestones)
16. [Open questions](#16-open-questions)

---

## 1. Goals and non-goals

### Goals

- **Fast.** Good enough to be the default transport on ordinary networks. The first packet should flow within two round trips, throughput should stay close to plain WireGuard, and packet loss should hurt it much less than it hurts single-connection TCP transports.
- **Unremarkable on the wire.** Every lane looks like Chrome talking to an ordinary HTTPS server.
- **Resilient.** It keeps working through injected resets, per-connection throttling, long-connection heuristics, SNI allowlists, and a phone moving between Wi-Fi and mobile data.
- **One protocol, several routes.** The same core runs straight to the node, or through a CDN when the node's IP address is blocked.
- **No home-made cryptography.** Real TLS 1.3 on the outside and WireGuard on the inside. Tectonic adds only authentication, framing, scheduling and shaping, built from standard primitives (HMAC-SHA256, HKDF and TLS exporters).

### Non-goals

- **IP allowlists.** No protocol gets through a network that only lets traffic reach approved IP addresses. SNI allowlists are a different matter; [section 9](#9-sni-modes) covers them.
- **Secrecy.** The code is public under GPL-3.0, and nothing in the design depends on a censor not knowing how it works.
- **Replacing WireGuard.** Tectonic only carries WireGuard. WireGuard still provides the end-to-end encryption and keys.

---

## 2. What makes it different

Most of these ideas exist somewhere in some form. What's new is combining them, and designing every part around the fact that the payload is always WireGuard datagrams, never a byte stream.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/head-of-line-dark.svg" />
  <img src="assets/head-of-line-light.svg" alt="On one TCP connection, losing packet 2 holds packets 3 to 6 until it is retransmitted. With Tectonic lanes, only the lane that lost a packet waits; the others reach WireGuard immediately." width="100%" />
</picture>

> [!NOTE]
> The figure shows the idea as first drawn, with packets handed to WireGuard the moment they arrive. Measured that way, the TCP connections inside the tunnel took every packet that arrived out of turn for a lost one. As built, the receiver puts packets back in order and waits for a late one, so a lost segment delays the tunnel much as it would delay one connection; see [Putting packets back in order](#putting-packets-back-in-order). What lanes add under loss is capacity, not less delay.

| | Idea | What it does |
|---|---|---|
| 01 | **Unordered lanes** | WireGuard packets are spread across several TLS lanes, with no order shared between them. The receiver merges them back into WireGuard's own order, waiting for a late packet while its lane's TCP recovers. Each lane has its own congestion window, so on a lossy path the lanes together carry more than one connection would. |
| 02 | **Free deduplication** | WireGuard's anti-replay window already drops duplicate packets. That lets us send a small, urgent packet on two lanes without any bookkeeping on the receiving end. |
| 03 | **Lane churn** | Each lane lives from tens of seconds to a few minutes, and a replacement opens before the old one closes, the way a browser cycles connections. No single connection runs for hours, and how often lanes turn over is set by time, never by how fast the tunnel runs. |
| 04 | **Throttle detection** | If adding a lane raises total throughput while each lane stays capped, the network is throttling per connection. Tectonic responds by adding lanes, up to a limit. |
| 05 | **Our own identity** | By default each node serves a real website on a domain we own, with a real certificate. SNI, IP address and certificate all agree. |
| 06 | **Channel-bound login** | The login is tied to its TLS session through a TLS exporter, so a captured login doesn't work on any other connection. A probe that fails it is served the website. |
| 07 | **Shaping budget** | Padding goes where the real traffic would give WireGuard away: handshakes, keepalives, idle periods and small packets. A large download already looks like a download, so its records are filled the way a download's are and take almost none. |
| 08 | **Sessions outlive connections** | A session belongs to the device, not to a TCP connection. Every lane can drop during a network change, and the new lanes rejoin the same session. |
| 09 | **Any SNI, or none** | The login happens inside TLS, so the server accepts whatever name the network allows, or no name at all. |

---

## 3. How it works

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/lanes-dark.svg" />
  <img src="assets/lanes-light.svg" alt="WireGuard on the device sends to the Tectonic client on loopback. The client spreads packets, out of order, across several TLS lanes to the Tectonic server on the node, which hands them to WireGuard as they arrive. A firewall sees Chrome visiting a website; a probe that fails login gets the cover website." width="100%" />
</picture>

On the device, WireGuard sends to a loopback port, as it does with every other PangeaVPN transport. The Tectonic client spreads those packets across its lanes. The server merges what arrives on the lanes back into the order WireGuard sent it and passes it to the node's WireGuard. A packet waits only while an earlier one is still on its way on another lane.

From the daemon's point of view, Tectonic is one more transport. It brings up a loopback UDP listener and points WireGuard's endpoint at it, or, where it runs wireguard-go itself, gives the device a `Bind` over the connection and skips the loopback socket.

---

## 4. Connecting, step by step

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/connect-dark.svg" />
  <img src="assets/connect-light.svg" alt="The client opens TCP, sends a Chrome ClientHello, and as soon as TLS finishes sends its login and the first WireGuard packet together, within two round trips. The node replies WELCOME or serves its website. A second lane joins with TLS resumption." width="100%" />
</picture>

1. **Provisioning.** When the user connects, the hub returns a `tectonic` profile block containing the node address, a cover domain, a `key_id` and a `device_key`, plus an optional CDN route.
2. **First lane.** The client opens TCP to the node and starts a TLS 1.3 handshake with Chrome's ClientHello (via uTLS), offering ALPN `h2`. The SNI depends on the [SNI mode](#9-sni-modes).
3. **Login in the first flight.** As soon as the TLS handshake completes, the client sends `HELLO` and the first WireGuard packet without waiting for a reply, in the two records Chrome opens HTTP/2 with: one of 87 bytes on the wire, then one the size of a first request. `HELLO` begins the first record and ends in the second.
4. **The server decides.** Every connection belongs to the cover website's web server from the moment it is accepted. The web server runs the TLS handshake and, on HTTP/2, sends its `SETTINGS` frame at once, as it does for any visitor. The node looks for a `HELLO` in the first record the web server reads. A valid one takes the connection for a lane: the server replies `WELCOME` in records sized like the start of a page, and the lane carries tunnel traffic. Anything else stays with the web server, which answers as it would answer any visitor.
5. **More lanes.** A second lane opens straight away using TLS session resumption, the way a returning browser reconnects, and joins the same session. A daemon that gives its connections one session cache (`Config.SessionCache`) has the first lane of the next connection resume too, rather than fetch the certificate again.
6. **Steady state.** Lanes are retired and replaced on a browser-like schedule, and the pool grows if per-connection throttling is detected.
7. **Network change.** If every lane dies, the client reconnects with the same `session_id` within the resume window (60 s by default). WireGuard's session carries on without noticing. Told of the change, or that the same network has come back, it gives up the dials under way and opens a lane at once rather than waiting out a backoff.

> [!TIP]
> **Time to first packet** is one TCP round trip plus one TLS 1.3 round trip. Logging in adds nothing, because the client doesn't wait for `WELCOME` before it starts sending. On a network the client hasn't seen, that holds while the first SNI mode it tries is the only attempt under way; once a second mode has been started alongside it, the first packet goes on whichever lane logs in, right after its `WELCOME`.

---

## 5. Authentication

### Keys without per-device sync

Each node, or each region, holds one secret, `node_secret`. The hub knows every node's secret and issues each device a credential for the node it's about to use:

```text
key_id     = 16 random bytes ‖ expiry (uint32, unix days)        // 20 bytes
device_key = HMAC-SHA256(node_secret, "tectonic device v1" ‖ key_id)
```

The node recomputes `device_key` from the `key_id`, so it needs no device database and nothing synced from the hub. A `key_id` can't be forged, and its expiry can't be extended, without knowing `node_secret`. The hub reissues credentials before they expire. To revoke one early, the hub pushes a short list of `key_id`s to deny.

### HELLO

```text
exporter = TLS-Exporter("EXPORTER-tectonic-hello", context = "", 32 bytes)
lane_key = HKDF-SHA256(ikm = device_key, salt = exporter, info = "tectonic lane v1")

HELLO
  version     1 byte    = 1
  flags       1 byte    bit 0: join an existing session
                        bit 1: on cellular; bit 2: gaming mode (§7)
                        bit 3: each connection is capped (§7)
  key_id     20 bytes
  session_id 16 bytes   zeros for a new session
  timestamp   8 bytes   unix seconds
  tag        32 bytes   HMAC-SHA256(lane_key, all fields above)
```

- **Channel binding.** The exporter value is unique to each TLS connection, so a `HELLO` copied from one connection fails on every other. The ±120 s timestamp window is a second line of defence against replay.
- **A CDN lane's login is bound to its WebSocket key** instead, because the client's TLS ends at the CDN ([section 10](#10-carriers)). That key travels in the clear on the leg the CDN forwards over, and the client chooses it, so the node accepts each key once and remembers the keys it has accepted for twice the timestamp window. Without that, a recorded upgrade and first message opened a second lane on the victim's session for as long as both timestamps held.
- **Joining a session** requires the same `key_id` that created it, so a leaked `session_id` is useless on its own.
- **Constant-time checks.** Success and failure take the same time, so a probe learns nothing from how fast the server answers.
- **The node looks for the login before the web server answers.** The check is made on the client's first record as soon as the TLS handshake ends, when that record has already arrived, which it has whenever the client sends it in the flight after its `Finished`. Made in the web server's own first read instead, the few microseconds it takes decide a race inside net/http's HTTP/2 server between the `SETTINGS` frame it writes and the close that follows a first record it doesn't like: on a 50 ms path the node sent `SETTINGS` to 37% of bad-preface probes where a Go web server sends it to 21% (n=2000 each, p≈1e-27), and with the check moved, to 21%.
- **A login that stops inside its tag** is waited out for two seconds, not for as long as a web server waits for a request that never comes. Only the holder of a device key can reach that wait, and its records are sent in one flight, so two seconds covers a path that lost the segment carrying the rest.
- **What a credential may hold.** One `key_id` holds four sessions at once and each new one ends whichever of them has gone longest without a lane logging in, so a device that restarts always gets in and a leaked credential costs the node four sessions rather than as many as it opens. Lanes are short-lived, so a session a device is using takes a new one every minute or two and a session nothing is using takes none: ending the first to start instead would mean that whoever copied a credential could always pick off the device's own session, which is the oldest of them and the busiest. A node holds 4096 sessions in all, and past that a login that would start one is refused while joins still work. Measured, a session costs about 250 KB and three file descriptors before it carries anything, so one credential could otherwise take a node's memory on its own.

### When the login fails

The server never sends a Tectonic-specific error, and it never waits where a web server would not. The cover website's web server has every connection from the start, so a client that doesn't log in gets exactly what that web server gives anyone: its `SETTINGS` frame first on HTTP/2, the site for a valid request, an ordinary `400 Bad Request` for anything else, one timeout if it stalls, and a TLS close alert when the server hangs up.

A login is looked for only on a TLS 1.3 connection that negotiated HTTP/2, in the first record the client sends. That record must hold `HELLO`'s fields and at least 16 bytes of its tag. The rest of the tag may follow in the next record, and the node waits for it only if the part that arrived is right. The check runs on every first record, whatever is in it, so how long it takes says nothing about what the client sent.

> [!NOTE]
> Build the node with Go 1.27 or newer. From that version Go's web server serves a connection the node has wrapped exactly as it serves one it accepted itself. Built with an older Go, the node runs the handshake itself and sends `SETTINGS` on the web server's behalf, which is close to a Go web server but not identical, and it logs a warning at start.

---

## 6. Wire format

Inside TLS, a lane carries a series of frames. Several frames can share one TLS record, a frame can begin in one record and end in the next, and the shaper decides how big each record is.

On a direct lane the server's first bytes are the web server's HTTP/2 `SETTINGS` frame, sent before the node knows the connection is a lane. The client reads past it, and Tectonic's frames follow.

```text
frame = type (1 byte) ‖ length (2 bytes, big-endian) ‖ body (length bytes)
```

| Type | Name | Direction | Body |
|---|---|---|---|
| `0x01` | `HELLO` | C → S | The login described above. Always the first frame on a lane. |
| `0x02` | `WELCOME` | S → C | `session_id`, `max_lanes`, `resume_window`, shaping profile ID |
| `0x03` | `DATA` | both | Exactly one WireGuard datagram. No sequence number, because WireGuard's own counters handle ordering and duplicates. |
| `0x04` | `PAD` | both | Zeros. Thrown away on receipt. |
| `0x05` | `PING` / `PONG` | both | An 8-byte token, used to measure each lane's round-trip time |
| `0x06` | `RETIRE` | both | "No new `DATA` on this lane." The lane finishes what it's sending, then closes: the server with TLS `close_notify`, as a web server does, and the client with a TCP FIN alone, as Chrome does. |
| `0x07` | `CLOSE` | both | Ends the whole session. 1-byte reason code. |
| `0x08` | `LOST` | both | A WireGuard key index, a counter and a count: datagrams the sender dropped, or never received from WireGuard, and will not send. The receiver stops waiting for them. |

A receiver skips any frame type it doesn't recognise, using the length field, so new frame types can be added without breaking older clients.

---

## 7. Lanes and the scheduler

### Choosing a lane

For each outgoing WireGuard packet, the scheduler estimates when each lane would deliver it:

```text
eta(lane) = queued_bytes(lane) / rate(lane) + srtt(lane) / 2
```

`queued_bytes` is everything the lane has yet to write, including the rest of a packet that the last record began.

It keeps the lanes in order of preference, newest first, and sends the packet on the most preferred lane whose estimate is within a small margin (a sixteenth of that lane's round trip) of the earliest.

- **One lane while one lane is enough.** Traffic a single lane can carry stays on that lane, in order. Once the lane falls behind, the overflow spills to the next, and each packet still goes where it should arrive about as early as anywhere.
- **Shallow socket buffers.** Each lane sets `TCP_NOTSENT_LOWAT`, so the operating system holds only a little unsent data. The queue stays in Tectonic's scheduler, which can still steer packets to the fastest lane. This also keeps latency low while the tunnel is busy.
- **What the kernel holds counts.** Where the platform has `TCP_INFO`, `queued_bytes` includes the bytes the kernel has taken and not sent, and `rate` is what the connection can send now: its congestion window each round trip, or its pacing rate if it paces. The lane reads them again whenever it writes, and at most every millisecond while anything is in flight. A connection that has just opened may send ten segments and then nothing for a round trip. Counted by its own queue alone it looks empty, and takes packets that then wait in the kernel while another lane had room.
- **Without `TCP_INFO`,** rate and RTT come from `PING`/`PONG`. Windows has no `TCP_NOTSENT_LOWAT` but has `SIO_TCP_INFO` (Windows 10 1703 and later), so there the round trip and the retransmissions come from the kernel and the rest as below.
- **A record is no larger than the lane sends in a moment.** Nothing in a TLS record can be used until all of it has arrived, so a record holds no more than its connection sends in a thirty-second of the round trip (between 1 and 4 ms), and always at least one packet. At 100 Mbit/s that is a full 16 KB record. On a paced connection that has just opened it is one packet. A record this limit ends stops inside its last packet, like any bulk record that would end between packets (see [Traffic shaping](#8-traffic-shaping)), and the rest of that packet follows at once. That packet waits on two records, so it waits a moment longer, and that is the limit's cost.
- **Paced or not.** A connection that paces (BBR, or any connection on a host whose queueing discipline is `fq`) sends at its pacing rate however much window it has. One that doesn't sends whatever its window has room for at once, so that much can share a record. The kernel reports a pacing rate either way. A lane takes its connection to pace if it runs BBR, or once it has been seen holding back segments its window had room for.
- **Small packets first.** Within a lane, packets of 128 bytes or less (1280 in gaming mode) go out ahead of the larger ones queued there, so a download doesn't make pings and ACKs wait behind it.
- **A full queue drops.** A lane's queue is full once its oldest packet has waited about a round trip. When every lane is full the packet is dropped, which the TCP connections inside the tunnel read the way they would read a full link. The sender tells the receiver which packets it dropped (`LOST`), so the receiver does not wait for them.

Both the estimate and the record limit matter most while a TCP connection inside the tunnel is in slow start. It stops growing as soon as its round trip rises by an eighth (HyStart), and a few packets held up for a round trip behind a new lane's window, or for tens of milliseconds inside a large record on a slow lane, are enough. Measured on a 150 ms path, the connection left slow start at 29 packets without them and at about 1300 with them.

### Without `TCP_NOTSENT_LOWAT`

Where the socket option is missing (Windows, and the benchmark's simulated hosts), a lane has to keep the kernel's buffer shallow by itself. It sends `PING`s several times a round trip and treats the bytes no `PONG` has confirmed as still outstanding.

- **Window.** The lane writes no more than a multiple of what it delivers in one round trip: three times while `PONG`s come back on time and its rate is still rising, as it does while the connection is in slow start; twice once the rate is steady; one and a half times once `PONG`s come back late, which means bytes are already waiting below it. It is never held under 64 KB until the lane is at its capacity, with `PONG`s late and the rate no longer rising. From there the least is what the lane delivers in 60 ms, and a record at any rate, because on a 5 Mbit/s uplink 64 KB is 100 ms ahead of every ping. It can't be much less than the round trips a path has when its delay varies: with a 10 ms round trip and 30 ms of jitter each way, 30 ms of delivery cost a fifth of an upload, because a lane that delivers less for want of a window takes that for its rate and narrows the window again. In gaming mode a lane at its capacity keeps to one and a quarter times and to 30 ms, and an upload may pay for that on such a path.
- **Estimate.** `queued_bytes` counts the outstanding bytes too, less what the connection carries in flight without any of it waiting. A lane is offered a little more than it was last seen to deliver, and only while its `PONG`s are on time. A new lane isn't counted on until its first `PONG` is back.
- **Pacing.** A lane that is at its capacity spaces its writes out, so a burst from the tunnel waits in the lane's queue instead of overflowing a queue on the path.
- **Retransmissions.** The scheduler copies small packets to a second lane while a lane's connection is recovering from loss. On Windows the lane sees each retransmission in `SIO_TCP_INFO`; elsewhere, and on Windows while a timeout is under way, the sign is a `PING` long overdue. Seeing retransmissions took the p95 of a ping beside an upload, on a Windows client with 1% loss on a 5 Mbit/s, 40 ms uplink, from 106 to 93 ms (median of seven runs each).
- **Whole packets.** A full record doesn't stop inside a packet, since the window could close behind it for a round trip or more and leave the packet half sent, where the lane's queue no longer shows it waiting. A bulk record that ends between packets is still cut inside its last one (see [Traffic shaping](#8-traffic-shaping)), but the rest of that packet goes in the very next record, whatever the window, the session's send limit or the pacer say: at most one packet's worth past them.

The aim throughout is that anything the tunnel can't carry yet waits in Tectonic's queue, where it can be steered or dropped, and not below it. A queue on the path that overflows drops the lane's own TCP segments, and the lane then stalls on a retransmission.

### When a lane's congestion control doesn't push back

All of the above leans on each lane's own congestion control to say what the path carries: a connection that is sending all it may takes no more, its lane's queue fills, and a full queue drops. Not every congestion control says so. BBR starts a connection at nearly three times the rate it has measured, and leaves that phase only after several round trips with data always waiting to be sent. The TCP inside the tunnel is clocked by its own acknowledgements and rarely offers a lane more than the lane is carrying, so a BBR lane can stay in that phase for as long as it lives, passing on whatever it is given. Nothing then stands between the TCP inside the tunnel and the queue on the path. On a clean link with a BBR node, the lanes retransmitted a quarter of what they sent.

So a session has a send limit of its own, shared by its lanes.

- **Off until the path shows it is overloaded.** Over a stretch of two round trips, the lanes' connections retransmitted more than 5% of what they sent while their round trips had risen, which means a queue on the path. Two such stretches in a row bring the limit on. Loss alone doesn't: a path can lose packets at random, and a lane that rides that out is doing what it should. A connection that backs off when it loses packets has done so by the second stretch.
- **Then the session writes no faster than the path has been delivering.** What the tunnel offers beyond that waits in the lanes' queues, where a full queue drops. Small packets and control frames don't wait.
- **The rate follows the path smoothly.** Every time it falls, the lanes' queues fill and drop, and a TCP connection made to back off every second never gets back to what the path carries. So the rate moves a percent or two a stretch: up while there is no queue on the path, and with a queue it settles where the path drops about 2% of what it is sent. Only when the path is found overloaded again does it jump back to what is being delivered.
- **It goes when it isn't needed,** once the session has used less than half of it for a while.
- **It stands down on a path it doesn't fit.** On a path that limits each connection separately, a lane given more than its connection may carry loses the excess while another lane has room, so holding the session to what it delivers makes it deliver less again. If the rate falls under 70% of the highest it has been, the limit stands down, for 30 s the first time and twice as long each time after. It also stands down, at both ends, for as long as the client's throttle check finds each connection capped: the client's lanes say so in their `HELLO` (flag bit 3). Under a 4 Mbit/s cap with a BBR node that took the median of six runs from 13.6 to 20.1 Mbit/s; in a third of runs the check never confirms the cap and the session stays on three lanes, as it did before.

- **In gaming mode it holds the queue down as well.** A queue on the path alone brings the limit on, with or without loss, and while the path queues the session writes at 90% of what it delivers, so the queue drains within a few stretches rather than sitting at the bottleneck. What a game sends skips the lanes' queues, where the rest now waits. In gaming mode, a ping inside the tunnel under a saturating download (20 Mbit/s, 50 ms) went from a p95 of 110–133 ms, 2.4× idle, to 80–98 ms, 1.9×, and the download was as fast.
- **A client that knows its line does better, and takes over.** The limit acts on a queue once it is there, and in gaming mode it pays for a short one with a tenth of the path. A client that stays on one line, such as a router, can be told what that line delivers (`Config.ReceiveRate`). Its lanes then share one TCP receive window, what the rate fills in a round trip and 20 ms more, so the node can't have more than that on its way however many lanes there are, and their `HELLO` stands the node's limit down (flag bit 3 again). On a router in gaming mode, behind a 280 Mbit/s line whose queue holds 25 ms, that took a download from 88% to 92% of what the line carries without a tunnel, a ping beside it from 69 to 44 ms, and what the node sent again from 1100 packets a second to 25. It needs Linux and `CAP_NET_ADMIN`. The rate is a setting rather than measured, because a window worked out from what arrives also decides what arrives.
- **Those windows open beside somebody else's download.** They end the first phase of BBR, in which it sends nearly three times what it has measured, and in which the lanes of a download otherwise mostly stay. That phase is what gives a session its place beside another download, and opening the windows later doesn't bring it back, so the client opens new lanes as well. What shows it is the rate: if for six seconds that is under four fifths of what the line is said to carry, and not growing, the client tries it. The old lanes go some five seconds after the new ones are up, and what the session gets counts from then on. If it is a twentieth more than before, the windows stay open for about two minutes, and for about four each time the next try, soon after, finds the same. If not, the line carries less than it is said to or there isn't more to download, and the windows are fitted for as long. So a client replaces its lanes once in two to five minutes more than it would anyway, at irregular times, and not for a download of a few seconds. A rate under a tenth of the line's is a call or a stream and is let be, unless the round trip shows a queue so long that the windows allow no more. For as long as a try lasts the throttle check rests, since either would take the other's gain for its own. The node's limit stays down while the windows are open, in gaming mode too: there it gives the line to the other download, as the windows did.

  In the lab, on lines of 100 Mbit/s and 15 ms, in gaming mode with a game beside the download (three runs of three minutes; one or two where nobody else downloads):

  | Line | Windows never fitted | Always fitted | Fitted on trial |
  |---|---|---|---|
  | Shared with a download, a queue of 25 ms | 58 ± 6 | 69 ± 3 | 70 ± 1 |
  | Shared with a download, a queue of 60 ms | 63 ± 2 | 45 ± 1 | 56 ± 2 |
  | Nobody else's download, the line at 70% | | 68.3 | 68.0 |
  | Nobody else on it | | 88.2 | 88.1 |

  Where the queue is long the trial wins back some 60% of what the windows cost, and the rest goes while it finds out, each time anew. Where it is short the gain is in the first half minute, 76 instead of 59 Mbit/s: later the throttle check has opened more lanes anyway. A ping inside the tunnel took 46 and 69 ms with the trial, 48 and 80 with windows always fitted; its slowest hundredth 89 and 147 ms against 88 and 113, since the lanes keep the long queue full again, as they do without the windows.

The figures come from `TCP_INFO`, so the limit works where a lane has it and stays off elsewhere. Windows is left out on purpose: fed from `SIO_TCP_INFO`, the limit held a Windows uplink's queue in gaming mode no lower than the lanes' own pacing on `PONG`s already did.

### When the lanes overfill a short queue

BBR has up to twice as much on its way as it takes the path to hold. One connection gets away with that on most lines. A session has two or more on the same one, and where the queue there is short, as a cable line's is, they overflow it several times a second, both at once. The send limit above lets that be: the queue holds, and under 5% is lost. But the receiver keeps everything behind each loss waiting until it has been sent again, and the TCP connections inside slow down. In the evening, when the line itself carries less, it is worse.

So with `-bound` the node bounds how much a session has on its way, over all its lanes: the most it has delivered a second in the last ten seconds, times the round trip and a margin of 20 ms. A lane that finds the bound reached holds its DATA until acknowledgements make room. The bound decides what is delivered, and what is delivered decides the bound, so most of it is there to keep it from lowering itself:

- **None until the rate has stopped growing.** Three seconds have to bring no more than a twentieth above the three before. Beside somebody else's download a session takes some ten seconds to win its share of the line, and one that is held before that never does.
- **It is on trial.** What the session got before the bound came on is what it has to get with it. If three seconds bring a tenth less, the bound lets go until the rate has stopped growing again. If that is a twentieth more than with the bound, the bound was the reason, and it stands down. If not, the line itself carries less, and the bound comes back. A smaller loss doesn't show that way, so it also lets go after ten seconds, then twenty, forty and eighty. A line that carries less for a moment looks the same as harm, but only once: a loss that comes more than ten seconds after the bound has it begin anew, and not stand down. It then lets go again after ten seconds at most, so a loss that is there to stay is found the second time. After ten seconds without a download the trial begins again; a rest under way runs to its end.
- **It makes way where the queue is deep.** When the round trip is more than a quarter longer than the path and a queue of 20 ms (or half the path, where that is more), by 60 ms in all, which takes from a third of a second to a few seconds, the bound is off for half a minute. That begins again for as long as the queue stays that deep, and on a path of over 20 ms a queue as long as the path itself is allowed for by then, since a session that isn't held may fill as much on its own. The queue then belongs to somebody else's download or upload, and is too long for the lanes to overflow easily in any case. The round trip is measured against the least any lane has seen, until five minutes after the last lane that knew it: one that joined beside such a download knows only the path with its queue. An evening's cable line and a path of 150 ms never came near that in the lab, nor did a real cable line.
- **It opens for a moment,** by a third, every two to eight seconds. If an eighth more comes through than before, twice in a row, the margin was too small and grows by half. If nothing more does, it shrinks again.
- **It makes room for acknowledgements that come in batches,** as they do from cable modems, Wi-Fi and phones. They count as on their way until they come. A batch shows as more delivered at once than the path carries in that time, which is how BBR measures it too, and the margin is no less than an average one.
- **It stands down on a path it doesn't fit,** where a margin of 100 ms isn't enough. That is for 30 s the first time and twice as long each time after, as with the send limit, and the same goes for a trial that finds harm.
- **Each lane counts for what it can have on its way.** A lane left on a dead path holds what it holds until it times out, and one that goes by the CDN ends next to the node. So a lane counts for no more than twice what it has lately delivered would need, and its round trip by how much it delivers. A lane with nothing on its way is never held.
- **Loss doesn't move it.** A path that loses packets at random carries as much as before.

It leaves lines under some 40 Mbit/s as they were, since it never goes below 256 KB. A client that knows its line (above) still gains from it: the rate it is told is the line's best, and the line carries less than that in the evening.

In the lab (kernel path, downloads of 25 to 60 s with and without it in turn, three rounds each):

| Line | Without | With | Difference |
|---|---|---|---|
| Slow cable line, 150 Mbit/s with a queue of 17 ms | 125.7 | 128.0 | +1.8% ± 0.2 |
| Cable line in the evening, 200 Mbit/s, shared | 132.5 | 134.3 | +1.4% ± 0.8 |
| 200 Mbit/s, nobody else on it | 171.0 | 169.2 | −1% ± 1.1 |
| Another continent, 50 Mbit/s, 150 ms | 33.7 | 36.1 | +7% ± 4 |
| LTE, 30 Mbit/s, 70 ms | 23.1 | 23.0 | 0% ± 1 |
| Lossy international, 20 Mbit/s, 200 ms | 14.1 | 13.9 | −2% ± 6 |

Rates are in Mbit/s inside the tunnel, and the ± is one standard error. Without the trial and the wait for the rate to stop growing the gain on the two cable lines was one and a half to four times that, and what it cost beside other downloads was far more (below). Measured then: what the lanes sent again fell by a tenth to two thirds on the fast lines, under a 4 Mbit/s cap on each connection the rate for a given number of lanes was the same, and it took up to 3% more CPU time for each byte, and on the lossy line a tenth more.

Where somebody else downloads on the same line, BBR holds its own against that download, and a session that is bounded for long gives way to it. That cost up to a quarter of the speed before the bound went on trial and made way for deep queues. In the lab, on a line of 100 Mbit/s with one ordinary download beside the tunnel's, or an upload that begins (35 s each, three pairs, two at 120 ms):

| Line | Without | With | Difference | It was |
|---|---|---|---|---|
| Shared with a download, a queue of 25 ms | 72.6 | 77.3 | +7% ± 4 | |
| Shared with a download, a queue of 30 ms | 81.6 | 76.1 | −7% ± 2 | |
| Shared with a download, a queue of 60 ms | 73.1 | 69.7 | −5% ± 4 | −23% ± 5 |
| Shared with a download, a queue of 120 ms | 59.8 | 55.2 | −8% ± 9 | −18% ± 16 |
| 45 ms, and 50 ms more once an upload begins | 82.5 | 81.5 | −1% ± 1 | −7% ± 5 |
| 45 ms, and 110 ms more once an upload begins | 75.7 | 73.7 | −3% ± 2 | −10% ± 8 |

So a small price is left, of some 3% on average, for a gain of 1 to 2% on cable lines and perhaps more on long ones. On a real home line, on an evening that turned out quiet, an earlier form made no difference: −0.2% ± 0.6 over 18 pairs. Until it has shown a gain on a real line it is off unless the node is started with `-bound`.

### When BBR stops to take a reading

BBR goes by the shortest round trip it has seen. When that reading is ten seconds old it cuts the connection to four packets a round trip for 200 ms, to drain the queue and take another. In the tunnel that stops more than the one lane: what the lane had been given waits in the kernel, the receiver holds everything behind it to keep the order, and the TCP connections inside run out of acknowledgements. Under a download the whole tunnel stood still for a quarter of a second, once every ten seconds for each lane.

The kernel leaves the cut out for a connection that has just started again with nothing in flight, because its queue has drained already, and takes the reading from the first acknowledgement. So a busy lane on BBR rests:

- **It stops writing** in time for its last acknowledgement to come back before the reading expires, and starts again so that the first one comes back after. That takes 20 to 40 ms on a short path and about a round trip on a long one. The lane reads the round trip BBR goes by from the kernel (`TCP_CC_INFO`), and a change in it says when the reading was taken.
- **The other lanes carry on.** The lane's estimate includes the rest for every packet that would still be queued when it begins, so the scheduler turns to the other lanes in time and the queue is nearly empty by then. What does wait is not counted as old when the queue is checked for being full.
- **Its first record is at least three segments long,** padded if need be. The kernel takes no reading from the acknowledgement of a lone small packet, which the other end may have delayed, and the next one would bring the cut.
- **It is not worth it everywhere.** A lane with little in flight doesn't rest, nor one whose round trip has shot up, for which the rest would be longer than the cut. A segment lost just before a rest is acknowledged too late, and the cut comes all the same. After three of those in a row the lane takes no rests for two minutes.

On a simulated line of 200 Mbit/s and 14.5 ms, a download through two lanes went from 171.8 to 175.2 Mbit/s (means of five runs of 30 s each, taken in turn), and the 50 ms stretches in which it all but stopped from 19 to 5 a run. All 20 rests spared the lane its cut. On paths that lose packets, 50 Mbit/s with 150 ms and 0.1% loss, 30 Mbit/s with 70 ms and bursts of loss, and 20 Mbit/s with 200 ms and 2%, the rate was the same within the noise. A segment lost just before a rest spoils it, so there 30 of 39, 15 of 21 and 1 of 15 rests spared the lane its cut, and loss costs a download far more than the cut does.

The node's `-no-rest` turns this off. It does nothing on a connection that doesn't run BBR.

### Putting packets back in order

Lanes are separate TCP connections, so packets spread across them arrive out of order. A TCP connection *inside* the tunnel reads a packet that turns up late as a lost one: it retransmits and slows down for a loss that never happened. The receiver therefore merges the lanes back into one ordered stream before handing packets to WireGuard.

- **No sequence numbers.** WireGuard's data header is in the clear and carries a counter that rises by one per packet. The merge uses that.
- **Late or lost.** Each lane is an ordered, reliable stream, and the sender puts packets on a lane in counter order. So a lane that has delivered counter *c* will never deliver anything below *c*. A missing packet is known to be lost the moment every lane has delivered something beyond it, and the packets behind it go on at once. Until then it is still on its way, and they wait for it.
- **The sender says what it dropped.** A packet that no lane would take, or that never reached Tectonic from WireGuard (a socket buffer overflowed), is not late. It is gone, and only the sender knows. The sender follows WireGuard's counters too, and reports the gaps in a `LOST` frame on the lane that takes the next packet. The receiver gives those packets their places in the order without waiting.
- **Everything else is waited for.** A packet that was put on a lane arrives, unless the lane dies: if a segment is lost, TCP sends it again, and the lane delivers nothing until it has. So the packets behind a gap wait for it: four of the lane's round trips plus 200 ms, and at most a second. That covers a fast retransmission (one to two round trips, which themselves double while a queue on the path is full) and a first retransmission timeout (the round trip plus at least 200 ms). The limit is for a lane that has died without closing, which costs one stall of that length.
- **But not on a lane that was already quiet.** That long wait is for a lane that was delivering when the gap appeared and then went silent: it has most likely lost a segment. A lane that had delivered nothing for two round trips before the gap is idle, or has only just joined, and the missing packet was more likely on a lane that has since died (a reset closes a lane with whatever was on it). If every lane that could still deliver the packet is like that, the wait is one and a half round trips (between 20 and 150 ms): long enough for a packet put on an idle lane at that moment to arrive.
- **Nor on a lane that carried no transfer.** The long wait keeps a transfer inside the tunnel from slowing down. A game or a call has nothing to slow down, and would rather have the next packet than wait for the last. So a lane that had delivered nothing over 592 bytes for as long counts as quiet too: that is a datagram of about 560 bytes, and a TCP connection that learns no larger size sends 608 here. On the simulator, a 60 Hz game alone at 10 ms and 1% loss went from a p95 of 136 ms to 75.
- **Why not sooner.** Handing on the packets behind a gap while the gap is still on its way looks like loss to a TCP connection inside the tunnel: it sends the whole stretch again and slows down. The first version waited one and a half round trips, just under what a fast retransmission takes. Measured on Linux TCP it gave up on thousands of packets a run, nearly all of which then arrived, and carried less than half as much.
- **Small packets don't wait.** Packets of 128 bytes or less (1280 in gaming mode, below), and anything that isn't WireGuard data, are handed on as they arrive. Nor does a packet too large to be WireGuard data at a 9000-byte MTU, six times what the apps allow.
- **Packets of a game's size keep their turn, though.** Outside gaming mode those of over 128 bytes wait behind a transfer, in the lane's queue and here. Sending them first where they come in a steady stream was tried, and a game beside a download went from a p95 of 112 ms to 57. But a TCP connection that writes 30 frames a second, as a remote desktop or a camera does, ends each in a packet of the same size and as steadily, and from the sizes and times, which are all either end sees, the two can't be told apart. Those last packets then overtook the rest of their frames, the connection took that for loss, and a frame beside a download took 2.4 s where it had taken 41 ms. So only a user who asks for gaming mode gets packets of that size out of turn.
- **What waits is bounded both ways.** At most 8192 packets wait at once, and at most 16 MiB; past either, the oldest gap of any flow is given up on. Both bounds are over every flow together, so the flow that filled them is the one given up on: during a rekey, when two flows run at once, giving up on the flow a packet had just arrived on instead would cost the other its reordering entirely. The count alone isn't enough, because a `DATA` frame carries up to 64 KiB where a WireGuard packet at a 1500-byte MTU is 1536, so a sender could pin half a gigabyte in the queue the count was chosen to hold 12 MiB in.

### Duplicating small urgent packets

While any lane is retransmitting, packets of 128 bytes or less are also copied onto the next-best lane. That covers WireGuard handshakes, keepalives, and most TCP ACKs from inside the tunnel. Duplication is capped at 5% of bandwidth and removes most of the latency spikes that loss would otherwise cause. The receiver doesn't need any logic for this, because WireGuard silently drops the second copy.

**Gaming mode.** A client can ask for more by setting HELLO flag bit 2. Both ends then copy every packet of 1280 bytes or less onto the next preferred lane, whatever the lanes are doing, up to 2 Mbit/s of copies each way. A game's traffic is light enough to stay on one lane, so a single lost segment stalls it for a whole retransmission; with the copy, the other lane delivers it on time and the receiver drops whichever arrives second. On a 10 ms link losing 1% of packets this took a 60 Hz game stream's p99 from 222 ms to 24–42 ms. The receiver hands those packets on as they arrive, as it does packets of 128 bytes or less. Every packet in the tunnel shares WireGuard's counter, so a copy that waited in the merge for a larger packet stuck behind a lost segment on the other lane was no sooner than the original: beside a download in the same tunnel, the same stream's median was 36–45 ms and its p99 225–258 ms, and handed on at once they are 15–22 ms and 77–131 ms, with the download as fast as before. In the lanes, those packets go ahead of anything larger waiting there, as packets of 128 bytes or less do, and a record carrying them leaves at once rather than wait a millisecond (beside a download, up to 10 ms) to fill. Where a lane keeps what it can't yet send in its own queue, as it does on Linux, Android, macOS and iOS, that took the stream beside a download from a median of 47–57 ms and a p99 of 101–116 ms to 35–36 ms and 66–69 ms, and the stream alone from 13 to 10–11 ms, level with WireGuard over UDP. Gaming mode always runs at least two lanes, whatever lane count the client is given, since a copy needs a lane to ride. It is off by default: two lanes carrying the same records at the same moments is a pattern a browser doesn't make.

### Lane churn

- Each lane's lifetime is drawn from a browser-like distribution (median about 90 s, range 20 s to 6 min), and its replacement opens when that is up, whatever the lane has carried. Time decides how often lanes turn over, not throughput. A download that opened a fresh connection every few seconds for as long as it lasted would mark the client far more plainly than anything one connection carries.
- Each lane also has a byte budget, drawn the same way around 2 GiB (455 MiB to 8 GiB). A lane that has carried its budget is replaced early, but never younger than a second lifetime drawn for it. So at any speed a lane lives for one lifetime or for the shorter of two, a median of about 60 s at worst. Below about 190 Mbit/s the budget rarely comes into it.
- Shortly before a lane expires, a replacement opens with TLS resumption. As the newest lane it takes the traffic, as fast as its connection can grow, while the old lane carries the rest. Once the traffic has moved off the old lane, it is sent `RETIRE`, finishes sending, and closes. The number of working lanes never drops during the switch.
- A client lane closes the way Chrome closes a connection: with a TCP FIN, never a TLS `close_notify`. Chrome doesn't send one, and its record (19 bytes) is a length no padded Tectonic record has, so as the last record from a client it would say the client is not Chrome. The node answers the FIN with its own `close_notify` and FIN, as Go's web server answers Chrome's.
- A lane's TCP keep-alive is Chrome's too: a probe after 45 s of silence and every 45 s from there, and none on Android and iOS. Go's own starts at 15 s, which put a bare probe in every gap between WireGuard's 25 s keepalives. Nothing rests on it, since a lane learns from its PINGs that its path has died. A program that opens lanes' connections itself should start from `lane.Dialer`.
- A new TCP connection next to a busy one grows slowly, so on a saturated link the old lane can stay for many seconds. It is retired regardless after 30 s, or once it has carried the most any lane's byte budget can be (8 GiB).
- If the network kills a lane, for example with a forged reset or a middlebox timeout, traffic moves to the remaining lanes at once and a replacement opens.
- A lane whose path dies without a word, as when a phone leaves Wi-Fi or a NAT forgets the connection, is noticed by its `PING`s: once the oldest has gone unanswered for four round trips, and at least a second, the lane is suspect. The scheduler gives it packets only when no other lane will take them, and the pool opens a lane in its place at once rather than when the lane times out, 15 s later. With every lane silenced mid-download, the download inside the tunnel had stalled for 25 s or more; it now stalls for 1.6 to 1.9 s.
- The pool dials one lane at a time, but a dial that has gone six round trips without returning (at least 2 s, at most 5), as one whose SYN vanished does, no longer holds up the next: a second starts beside it. Where the first dial after a path change hung, the download had stalled for 25.5 s, and now for 6.4 s.
- When the daemon says the device has changed network (`SetNetwork`), as the operating system tells it, the pool opens lanes on the new network at once, joining the session, and retires the old ones once the new ones carry it, much as a browser drops its connections when its address changes. A path change announced that way stalled the download for 0.5 to 0.7 s, where unannounced it costs 1.6 s.

### Lane count and throttle detection

- The pool runs 2 lanes while the tunnel carries a load (at least 1 Mbit/s in the last second's sample, or such a load less than 10 s ago) and one otherwise, and can grow to `max_lanes`. The server sets that limit: 6 by default, and 3 on cellular. A browser holds one connection to an origin, and browsing is light: in the bench's browsing exchange a session held a second connection 27% of the time where it had held one throughout, while a download still gets two lanes and was as fast as before. A client given a lane count of its own, or in gaming mode, runs that many all the time.
- **Throttle check.** Under load, if every lane settles at about the same rate and adding a lane adds about that much more again, the network is limiting each connection separately. The client keeps adding lanes while each one pays off, and closes lanes once they stop helping.
- When the tunnel is idle, the pool shrinks to a single lane. The moment is drawn for each idle period, anywhere between the tunnel going idle and its last lane closing (20 to 140 s after the last traffic with the default profile), so a connection doesn't close at the same offset in every session. Until then the pool keeps the lanes it has and opens none.
- **The last lane closes only once there is another, while WireGuard sends keepalives.** The node can't dial a client, so whatever arrives for a device with no lane open waits for its next one. Before, an idle phone's last lane closed 65 to 140 s after its last traffic and the next opened 20 to 50 s later: of 150 idle clients, each sent one packet at a random moment, one in six got it more than a second late, and up to 40 s. Now, when the lane's idle time is up, a fresh one opens beside it and takes over as in churn. The old one stays for a time drawn anew each time, 1 to 31 s: with no traffic to vary it, it would otherwise close the same 2 s after the new one's login all night. An observer sees short connections that follow one another, as an active tunnel's do, and never one that stays open for hours. A tunnel with no keepalives has nothing to be reached for, and still closes its last lane.

---

## 8. Traffic shaping

TLS hides what's inside the traffic, but WireGuard still has a recognisable shape: 148-byte and 92-byte handshakes, a fixed 32-byte keepalive on a regular timer, and MTU-sized data packets. Tectonic changes only what an observer can measure from outside, which is TLS record sizes and their timing.

| Traffic state | What Tectonic does | Overhead |
|---|---|---|
| Bulk transfer | While more is waiting than a record holds, fills every record to the full 16 KB, as a real download does, so a packet may begin in one record and end in the next. A record that would end between packets (the queue ran dry, the lane's record limit ended it, or the lane is one [without `TCP_NOTSENT_LOWAT`](#without-tcp_notsent_lowat), which only puts whole packets in a record) ends at a point drawn evenly inside its last packet instead, and the rest of that packet goes at once in the next record, or opens it when the session's send limit lets go, if that holds the lane. A slow lane that paces sends smaller ones (see [Choosing a lane](#choosing-a-lane)). | ≈ 0% |
| Interactive | Gives a record up to a millisecond to fill, then pads it to a length drawn evenly from the band above the one its size falls in. The profile's buckets are the band edges. | Small |
| Lane start | Sends the first flight in each direction as the records Chrome and the node's web server open with. From the client: 87 bytes, a request-sized record (460–470), and a 26 once the server answers. From the server, after the web server's own `SETTINGS` (62): the records the node's cover web server answers Chrome's first page load with, learned from the web server itself | The cover page, per lane |
| Idle | Absorbs WireGuard keepalives into browser-like idle behaviour: holds each one a random while and pads it to a length drawn from the profile's idle sizes. Replaces the lane every minute or two, or, where WireGuard sends no keepalives, closes it and opens a fresh one when traffic resumes | Tiny |

The wait matters as much as the padding. Packets inside the tunnel come in trains: the segments of a reply, the ACKs that answer them. Sent one to a record, each pays for its own TLS framing, its own padding and, being slightly larger than one TCP segment with them, two TCP headers. A millisecond is enough to turn a train into one record.

Where there is no train there is nothing to wait for. A game or a call sends one packet every ten milliseconds or so, and after four records in a row that held one packet, with nothing close to any of them, the next such packet goes at once. Two packets together, or one within 2 ms of the last record, and records wait again. Whatever a record is waiting for, a packet in more of a hurry that joins it takes the record along: a request among acknowledgements, a game's packet beside bulk.

On Windows a timer fires about half a millisecond late, so an interactive record there asks for that much less, and on a path under 16 ms, where the lateness would be most of the wait, it doesn't wait at all. Such a path pays for it in records: with a 10 ms round trip and both ends sending like this, the bench's browsing exchange took 10.4–12.2% more link bytes than WireGuard over UDP, against 8.5–9.3% with the wait. Only a Windows client's upstream does so in practice.

**A download's acknowledgements wait longer.** While a transfer is arriving and the only thing to send is small packets, those packets are the acknowledgements of the TCP inside the tunnel, and they are what a download's upstream is made of. One or two to a record turns the quiet direction into a stream of small records that nothing else on the network sends: over a clean 100 Mbit/s transfer a lane sent 50 records per MB where Brave sent 0.5 to 1.5, which one volumetric rule separates. They now wait up to 10 ms, and never more than a quarter of the round trip, which packs several times as many into each record: 17.6 records per MB, measured over six runs each, with the throughput unchanged (88.6 against 82.5 Mbit/s, ranges overlapping) and 3 ms on the loaded round trip inside the tunnel. It is still more than a browser sends, because the acknowledgements are real traffic that has to cross the lane; holding them longer would buy more cover at the TCP's expense, since that TCP is clocked by them. Small packets with nothing coming the other way are interactive traffic and wait only the usual millisecond. In a transfer both ways, the acknowledgements wait for each other in the same way when they go past `DATA` that the window, the send limit or the pacer is holding.

Padding to a fixed set of sizes would swap one pattern for another: every record would be one of a few lengths that nothing else on the network sends. So the buckets divide sizes into bands, and a record is padded to a length drawn evenly from the band above its own. Its length says which band it was in and nothing closer, and no length is more likely than the next. The default profile's bands are 16 bytes wide up to 256 and 32 wide above. WireGuard's fixed sizes share their bands with ordinary packets: a lone handshake initiation comes out at the lengths a 144-byte packet does, and a response at those of a TCP ACK. Neither is ever left at its own size.

A bulk record isn't padded: its packets are full-size, and their size is no secret. But full-size packets are all one size, so a record of whole packets is that size times a count, plus its framing: a lattice nothing else on the network shows, which a few dozen records give away. Moving the record's end to a point drawn evenly inside its last packet spreads its length evenly between one multiple and the next, and costs nothing but, sometimes, one more record. At least 64 bytes of the packet stay on each side of the cut, and the record that finishes the packet isn't padded either, since the cut already drew its length. The opening's last record and a lane's `CLOSE` never go between two parts of a packet, so records written while either waits end between packets as before.

Two more rules keep control frames from standing out. A `PONG` or `RETIRE` sent alone is padded as an interactive record whatever the lane is carrying. And no record is padded to fewer than 9 bytes, the size of HTTP/2's smallest frame (26 on the wire).

Shaping profiles are data, not code. `WELCOME` tells the client which profile to use, so new profiles can be rolled out from the hub without a protocol change.

The opening is data too. `client_first_flight` and `server_first_flight` list the records of each direction's first flight as size ranges, and `client_ack` is the record the client sends when the server's first bytes arrive. The frames and their padding are one byte stream cut at those record ends, so `HELLO` and `WELCOME` each straddle two records. The first client record must hold at least 65 bytes, enough for the node to recognise a login. The default profile's client sizes were measured from Chromium loading a node's cover site.

The server's opening is learned rather than written down. A node built with Go 1.27 or newer asks its own cover web server for the front page, sixteen times, sending exactly what Chrome sends, and keeps the records the web server writes after its `SETTINGS`: a `WINDOW_UPDATE`, the acknowledgement of Chrome's `SETTINGS`, the response's `HEADERS` and its `DATA`. How the web server groups those frames into records depends on how its goroutines happen to run, so one page load comes out as four records and another as two; each lane opens like one of the sixteen, drawn at random, and the node asks again every ten minutes in case the page changed. Two things are adjusted. The response's `Date` header is Huffman-coded, so its length moves with the second (22 or 23 bytes), and a lane's `HEADERS` record takes the length a visitor's would have in the second the lane opens; drawn a byte either side of the rehearsal's instead, 73 of 100 lanes carried a length no visitor got (0 of 998). And the rehearsal hands the web server Chrome's records the moment it reads, so it sometimes answers with its `WINDOW_UPDATE` and its `SETTINGS` acknowledgement in one record, which Chrome over a real network never got (0 of 19 loads at 80 ms); those loads are left out while any other is left. A lane that opened with any other sizes would be told apart from the site's visitors by its first records alone: a fixed "page-sized" record of 1 to 4 KB, where the real page is a few hundred bytes, put the opening of most lanes inside the published model of an encapsulated TLS handshake (Xue et al., USENIX Security 2024), which visitors to the same site never matched. A cover page larger than 64 KB, or a node built with an older Go, opens with the profile's `server_first_flight` instead.

The other fields: `buckets` are the band edges, `idle_sizes` are the edges of the ranges an idle record's length is drawn from, and `bulk_threshold` is how many waiting bytes make a lane's traffic a transfer. A profile whose buckets are far apart pays more padding for coarser sizes, and there the planner divides a few waiting packets between two records when that pads less. With the default profile's bands one record is always cheapest.

> [!WARNING]
> **The limit of shaping.** Shaping makes classification harder and more expensive. It can't rule out a well-resourced censor running machine-learning classifiers over whole flows. That's why the rest of the PangeaVPN transport cascade stays in place behind Tectonic.

---

## 9. SNI modes

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="assets/sni-modes-dark.svg" />
  <img src="assets/sni-modes-light.svg" alt="Three SNI modes: Own sends our cover domain with a real certificate; Borrowed sends any name the network allows with a pinned certificate; None sends no SNI, like Chrome opening an IP address." width="100%" />
</picture>

Networks filter on the handshake's server name in different ways, so the SNI is a per-network setting rather than one fixed value. Because the login happens *inside* TLS, **the server accepts any SNI, or none at all**.

| Mode | SNI sent | Certificate check | Best for |
|---|---|---|---|
| **Own** | The node's cover domain | Real Let's Encrypt certificate, verified by name | Open networks and blocklist censors. SNI, DNS, IP and certificate all agree. |
| **Borrowed** | Any name the network allows, from a list the hub supplies or typed in by the user | The node's default certificate, verified by SPKI pin | SNI allowlists that read the name but don't check it against the destination IP |
| **None** | No SNI extension, which is exactly what Chrome sends when it opens `https://<IP>` | Default certificate, verified by SPKI pin. Without pins, a Let's Encrypt IP certificate | SNI allowlists that let connections without an SNI through |

- **The certificate is hidden from the filter.** TLS 1.3 encrypts the server certificate, so a filter watching passively never sees that it doesn't match a borrowed name. The client still verifies the node through the pin.
- **How the server chooses a certificate.** If the SNI is the node's own domain, the server presents the real certificate. For any other name, or no name, it presents its default certificate, which is how most web servers behave. The default certificate is self-signed for `localhost` unless the node is given another name (`-default-cert-name`). It never carries the machine's hostname, which would publish every node's name to anyone who connects without the cover name.
- **TLS interception.** A middlebox whose CA the device trusts (a corporate proxy, a state certificate) passes the check by name. If it got the lane's first records it would read a `HELLO`, which is not the HTTP/2 preface and carries the credential's `key_id`. The login itself is safe, because it is bound to the TLS session the interceptor holds, not the node's. So when the hub sends `own_pins`, the SPKI hashes of the keys the own certificate may hold, Own mode also requires a match and refuses the interceptor's certificate before anything is sent. Borrowed and None mode already verify by pin. None mode accepts an IP certificate from a trusted root only when the hub sends no pins, since an interceptor can issue one for any address. The own certificate keeps its key across renewals, and the hub lists the next key's pin before a key changes.
- **A refused certificate is not a block.** A certificate that fails the check means an interceptor, a captive portal or the wrong server finished the handshake, and the lane sent it nothing. The search goes on to the next mode, whose pin refuses an interceptor in the same way, but the cover domain and the node's address are not marked as blocked. The CDN carrier checks its edge by name alone, which an interceptor the device trusts passes, and a CDN lane's first message is its login. So on a network where a lane has been served a certificate the device itself trusts for the name the lane asked for, no lane goes by the CDN for six hours, and each new one starts the time again. Only that counts: a captive portal's certificate, or a censor's self-signed one, cannot pass the check by name the CDN lane makes, so it says nothing about the CDN and leaves it on offer — the route the client is left with where the node's address is blocked. Otherwise a censor could serve one certificate and take the client off the network for the rest of the day. A direct lane that logs in ends the wait early too: its login is bound to the TLS it ran over and only the node can answer one bound to a session of its own, so whatever held the TLS is gone.
- **Active probes in borrowed mode** receive the default certificate and the cover website. That's ordinary behaviour for a server, though not a perfect disguise. REALITY handles this case better, which is one reason it stays in the cascade.
- **Picking the mode automatically.** On a network it hasn't seen before, the client tries the modes one after another for the first lane, the best disguise first: Own, then Borrowed, then None. The next mode's ClientHello goes out only when the mode before it has failed after its own went out (a reset, a failed handshake or a failed login), or has had no answer for a while. A failure moves on at once. Silence leaves the attempt running and starts the next alongside it, after six round trips as measured by the attempt's own TCP handshake, at least 2 s and at most 5 s. The first to log in is kept and remembered for the network, so the next connection goes straight to it. The cover domain is remembered with it: a weaker mode chosen before the profile had its current cover domain was chosen without Own on offer, so once the node gains Own mode the client works the mode out again, Own first.
- **Lanes spread across the node's addresses.** A browser coalesces onto one HTTP/2 connection per origin, so two lanes to one address is the plainest thing about a session: measured against Brave, it held one connection per address in 172 of 172 one-minute windows, where a session ran two lanes for 95% of its live time, and that alone told the two apart with 0.96 balanced accuracy. Where the profile gives the node more than one address, each lane takes the one carrying the fewest, so every address carries one lane at a time and the pool keeps its second congestion window. Two addresses of one node look like a name with two A records, which is what any CDN looks like, and the node needs no change: it already answers on every address it listens on. A mode search puts all its attempts on one address, because what it learns is about that address. Its first attempt races the node's addresses, as a browser does a name's (RFC 8305), starting the next whenever the last has failed or gone a quarter of a second unanswered, and every attempt after it goes to the address that answered: with a first address whose SYNs vanished, a search had found nothing after 30 s, and now finds its mode in 0.4 s. An address whose lanes never log in is left alone for 30 s, doubling to 10 minutes: one of a node's addresses can be unreachable from where the client is, an IPv6 address on a network without IPv6 or one a censor has null-routed, and an address that never works carries no lanes, so without that it would be the one with the fewest every time. Running one lane instead is the other way to the same cover, and costs between 7% and 31% of the throughput, most of it where a path loses packets ([§13](#13-measuring-speed)).
- **A mode weaker than Own runs out.** It is remembered with the time it was first chosen, and after six hours the client works the mode out again, Own first, however often it has been used since. The censor that forced the weaker mode may have gone, and a network reset once would otherwise keep its borrowed name for as long as the client runs. Six hours is also how long a cut cover domain stays off the list, so when the weaker mode runs out the cover domain is on offer again. Own itself never runs out: it is the best disguise, and a network where it works needs no second thought. What the search then settles on is settled from then, even when it is the same mode again: keeping the time it ran out at would leave the choice stale for good, and every lane after it would search the modes again — sending the cover domain to a network that cut it, and taking every lane to the node's first address, since a search dials that one alone.
- **What WELCOME asks for is held to what the client will do.** The login authenticates the node, but a node that is hostile or wrong says what it likes, and the wire format allows 255 lanes and an 18-hour resume window. The client takes at most as many lanes as its scheduler tracks, and a resume window of at most ten minutes.
- **A blocked cover domain is sent once.** Some censors, once they see a forbidden name, block everything between that client and that address and port for a while: the GFW for 90 to 180 s, starting the time over at each new match ("residual censorship"). Every mode connects to the same address, so the borrowed name and the nameless handshake that follow a reset are reset too, and a client that then started over from Own would send the forbidden name again and never get through (in the lab: 54 attempts in seven minutes, nothing delivered). So a cover domain that was reset, or went unanswered, after its ClientHello is left off the modes tried on that network for six hours. And when no mode logs in and two of them were cut off as soon as their ClientHellos went out, the block is taken to be on the address: the client tries no direct lane for 200 to 240 s, longer than the GFW's longest, using the CDN carrier meanwhile if the profile has one, and then tries the weaker modes. A search in which no ClientHello got out (the network was down) changes neither. These verdicts outlive the connection that learned them: a `ModeStore` that is also a `VerdictStore`, as the in-memory one is, keeps them, so a new connection that a daemon opens after giving up on the last one, during the block, neither sends the cover domain again nor dials the address until the wait is over. Before, it sent the cover domain again at once.
- **A mode whose lanes are frozen is left.** Some networks let a lane log in and then freeze it, with no reset, once it has carried a set amount: Russia's TSPU has been reported since 2025 to do this to TLS connections to foreign hosting companies after 14 to 25 KB, or some 25 packets either way, unless their server name is on its list. A client that went by logins alone stayed on Own for good, opening lane after lane that froze. So the client follows each direct lane after its login. When three in a row have gone silent with something sent and unanswered, each within 3 s of its login and at about the same volume (12 to 64 KB), it leaves that mode alone on that network for six hours, as it does a blocked cover domain, and works the mode out again without it. When every mode is cut, or no other logs in, it goes by the CDN carrier, if the profile has one, for as long as that works. Without a CDN that works, a lane that freezes still carries more than none, so the client goes back at once to the modes it left, and looks no further for an hour. It does not wait first as it would for a block on the address: that let the frozen lanes log in. In the lab, where only the borrowed name was let through, a session was on it 5 to 9 s after it began; before, it never left Own.
- **What does not count as frozen.** Lanes die young where nobody censors as well, when a NAT forgets them or a phone sleeps, and taking that for a cut would cost the user the best disguise for hours. A lane that dies after so much time rather than so many bytes is too old to count. So is one that was quiet for more than 3 s before it was found dead: an app that asks for the same few kilobytes every so often, behind a NAT that forgets connections in between, leaves a row of young lanes dead at one volume. Lanes that were up together count once, since one outage may have taken them all. A lane that got past 64 KB, closed in good order or lived for two minutes starts the count again. The price is that a cut goes unnoticed while traffic is so light that a lane takes longer than 3 s to reach it, or where nothing more is sent for 3 s after it.
- **Why not all three at once.** It would be faster where the cover name is silently dropped, but an observer would see three handshakes to one address under three names, and on a network that blocks nothing the weaker modes win as often as Own does. Tried in order, a network where Own works never sees a borrowed name or a nameless handshake, and the wait is paid once per network, only where a filter drops packets without answering.

### Domains for Own mode

- Nothing about a domain links it to PangeaVPN: no brand name in it, private WHOIS, and a registrar and DNS host different from ours.
- Every certificate is published in public Certificate Transparency logs, which censors can watch for new domains. Wildcard certificates keep each node's subdomain out of those logs.
- Use a few base domains, each with a subdomain per node. If one base domain gets blocked, the hub moves its nodes to a fresh one.
- Every domain serves a plausible small website.

---

## 10. Carriers

The core (login, frames, scheduler and shaper) doesn't care how a lane reaches the node.

| Carrier | What a lane is | When it's used |
|---|---|---|
| **Direct** | A TLS 1.3 connection to the node on port 443, using one of the [SNI modes](#9-sni-modes) | By default. This is the fastest route. |
| **CDN** | A WebSocket over TLS to a CDN edge, which forwards it to the node. `HELLO` is sent in the first WebSocket message, which carries the lane's whole opening, and the node also checks a header signed by the CDN. Where the CDN publishes ECH and the profile carries its `ECHConfigList`, the lane uses it as Chrome does, so the ClientHello names only the CDN's public name and the host goes encrypted. A lane that fails over ECH is dialed again without it, since a network that drops ECH would otherwise take this carrier away, and after two such lanes in a row the network's lanes leave ECH out for half an hour. That names the host in the clear there, which Chrome would not do. | When direct lanes can't open, for example because the node's IP is null-routed |

The client switches carriers within the same session, and direct and CDN lanes can briefly run side by side during the switch. The user sees one transport, Tectonic, that keeps working.

---

## 11. Threat model

| Attack | Tectonic's answer | What's left |
|---|---|---|
| Passive DPI on the handshake | Chrome's ClientHello via uTLS, brought up to date where uTLS lags: the `signature_algorithms` list opens with its own GREASE value and the three ML-DSA schemes, and `trust_anchors` lists the roots Chrome's own store has, as Chrome's has since uTLS's last Chrome profile (133). `cmd/wirecheck` compares it field by field with the browser on the machine it runs on: the same as Chrome 159's on Windows, for a page and for a WebSocket. In Own mode, SNI, IP and certificate all agree. | uTLS has to keep up with Chrome releases, and so does `chromeSpec`: the list of trust anchors follows Chrome's root store, and an old one is a sharper tell than none. `cmd/wirecheck` has to be run against the current Chrome before each release. Chrome on macOS and Android has not been compared |
| Active probing | Every connection is the cover website's web server until a valid login takes it, so a probe gets what a Go web server gives anyone: `SETTINGS` first on HTTP/2, the site, the same timeouts and the same close, and anything it downloads in records sized as Go sizes them, small at first and growing a segment at a time | The cover site has to look real and maintained. The node must be built with Go 1.27 or newer for an exact match. What a probe sees is a Go web server, which is itself a recognisable kind |
| Replaying a captured login | The login is bound to its TLS session's exporter, and checked against a timestamp window. A CDN lane's is bound to its WebSocket key, which the node accepts once | None known |
| Exhausting a node | Sessions are capped per credential and in all; a session's socket is opened only once its login is accepted | A credential holder can still open and close sessions as fast as the handshakes allow |
| Long-connection heuristics | Lane churn limits each connection's lifetime to minutes | A fast tunnel puts gigabytes on one connection, as a browser's download does. Several connections from one client to one server is itself a pattern, though browsers make more than one too |
| Per-connection throttling | Throttle detection adds lanes | A per-host throttle, which caps all connections to one server together, can't be beaten this way |
| Injected TCP resets | The lane is replaced and traffic continues on the others | Resetting every lane at once forces a rejoin, which takes about 2 RTT |
| Packet size and timing analysis | The shaping budget hides WireGuard's fixed sizes and keepalive timer | Machine-learning classifiers ([section 8](#8-traffic-shaping)) |
| SNI allowlist, or freezing connections whose name is not on one | Borrowed or None mode, chosen automatically and remembered per network | A filter that checks borrowed names against their real IPs *and* drops connections with no SNI. The CDN carrier is next. |
| Node IP blocked | CDN carrier | The CDN itself blocked. The cascade continues. |
| Cover domain blocked | The hub moves the node to a new domain | Needs a supply of domains |
| IP allowlist | Out of scope | Any protocol fails here |

---

## 12. Compared with existing protocols

This is a broad comparison of public designs. Each of them solves a real problem well.

| Protocol | What it does | How Tectonic differs |
|---|---|---|
| VLESS + REALITY | Borrows another site's TLS identity, and its server only accepts the names it's configured for | Uses our own identity by default. When it borrows a name, it accepts any name, or none. Traffic is spread across lanes rather than one connection. |
| Trojan | Real TLS plus a password, with a fallback website, over one long-lived stream | The login is bound to the TLS session, so it can't be replayed. Lanes churn, and a datagram isn't tied to one connection's order. |
| Cloak | Hides its login in ClientHello fields and multiplexes ordered streams over several connections | The ClientHello is untouched Chrome. Datagrams, not streams, are merged, with a bounded wait: a lane that dies without closing holds the others up for a second at most, and one that is reset for a round trip or two. |
| AnyTLS | TLS with padding aimed at defeating TLS-in-TLS detection | There's no TLS inside the TLS, because the payload is WireGuard. Shaping targets WireGuard's own patterns and costs almost nothing during bulk transfer. |
| NaiveProxy | Uses Chrome's real network stack and HTTP/2 CONNECT | Pure Go with no native library, so it runs on iOS too. Multiple lanes and datagram-native framing. |
| Speed-first VPN protocols | Built for speed, with little or no disguise | Speed comes from the scheduler, while the traffic still looks like browsing |

---

## 13. Measuring speed

`bench/` runs the client and server in a single process over a simulated link, where bandwidth, RTT, random and burst loss, and a per-connection rate cap can all be set. It compares Tectonic against REALITY and AnyTLS under identical conditions.

| Measurement | Target |
|---|---|
| Time to first WireGuard packet | ≤ 2 RTT |
| Throughput on a clean link (100 Mbit/s, 50 ms) | ≥ 90% of plain WireGuard over UDP |
| Throughput with 1% random loss | Clearly above REALITY and AnyTLS |
| Throughput under a 4 Mbit/s per-connection cap | Rises with the number of lanes, up to `max_lanes` |
| Latency under load | Ping inside the tunnel stays within 2× idle RTT during a saturating download |
| Recovery from a reset lane | No visible stall in a TCP transfer inside the tunnel |
| Bandwidth overhead | ≤ 3% during bulk transfer, ≤ 15% during interactive use |

> [!IMPORTANT]
> Tectonic won't be called faster until these numbers exist. After the lab benchmarks come field tests on real censored networks, through opt-in builds.

---

## 14. Code layout

This repository holds the protocol, and the PangeaVPN daemon imports it.

| Path | Contents |
|---|---|
| `wire/` | Frames, `HELLO` and `WELCOME`, key derivation. No I/O; unit- and fuzz-tested. |
| `lane/` | A single lane: dial, TLS, login, frame I/O, retire |
| `sched/` | The lane pool, scheduler, resequencer, duplication, churn and throttle detection |
| `shape/` | Shaping profiles and record-size planning |
| `server/` | The server: TLS listener, login check, cover-site fallback, session table, UDP forwarding to WireGuard |
| `client.go` | A small public API that dials a profile and returns a datagram connection for WireGuard |
| `cmd/tectonic-server/` | The node binary |
| `cmd/wirecheck/` | Compares a lane's ClientHello with the installed Chrome's, before a release |
| `bench/` | Simulated-link benchmarks |

In [pangeavpn-app](https://github.com/pangeavpn/pangeavpn-app), the integration is a thin `daemon/internal/tectonic` adapter that implements the daemon's transport interfaces. That repo also gets a `TectonicProfile` in the daemon state, a `tectonic` entry in the transport cascade, and a Tectonic option in the desktop, iOS and Android apps.

---

## 15. Milestones

| | Milestone | Done when |
|---|---|---|
| M0 | Design sign-off | This document is agreed and the open questions are answered |
| M1 | Core, single lane | `wire`, `lane` and `server` exist. An in-process end-to-end test carries a real WireGuard handshake, and a probe that fails login gets the cover site. |
| M2 | Lanes | The scheduler, in-order merging, duplication, churn and throttle detection work, and the benchmark harness has first numbers |
| M3 | Daemon integration | Tectonic can be chosen explicitly in the daemon. It isn't yet part of the automatic cascade. |
| M4 | Node deployment | `tectonic-server` and a cover site run on the nodes, and the hub issues credentials |
| M5 | SNI modes and shaping | All three SNI modes are chosen and remembered automatically per network. Shaping profiles are recorded from real Chrome sessions. A fingerprint audit is done. |
| M6 | CDN carrier | Lanes run over WebSocket through a CDN, and the client switches between direct and CDN carriers within a session |
| M7 | Apps and default | Tectonic is in the transport picker on all platforms. It becomes first in the automatic cascade once field data supports it. |

---

## 16. Open questions

1. **Domains.** One base domain per group of nodes, and who registers and rotates them?
2. **Node deployment.** Who deploys `tectonic-server`, and is port 443 free on every node?
3. **Hub changes.** The hub needs to hold the `node_secret`s and issue `key_id`/`device_key` pairs. It also needs a revocation list.
4. **Custom SNI in the apps.** A setting where users on allowlist networks type in a name their network allows. Which names should the hub supply by default?
5. **Mobile limits.** The maximum lane count on cellular, and whether lane churn costs noticeable battery.
