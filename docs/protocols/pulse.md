# Pulse Connect Secure (protocol notes)

Notes on the Pulse Connect Secure (now Ivanti Connect Secure) exchange as implemented in
`crates/polytunnel-pulse` and `crates/polytunnel-daemon/src/pulse.rs`. They are written from
the TCG's IF-T/TLS binding (TNC IF-T: Protocol Bindings for TLS), RFC 3748 (EAP), RFC 6733's
attribute layout, RFC 4303 (ESP) and the public protocol notes of the OpenConnect project. No
third-party code is copied. There is no open-source Pulse server, so the tests run against an
in-process fake server (`polytunnel_pulse::fake`) written from the same notes: they show
that the two sides agree with each other and with these notes, not with a real server. All
names and values below are examples.

## 1. The upgrade and IF-T

Everything runs on one TLS connection to the server (port 443 unless the profile says
otherwise):

```text
GET / HTTP/1.1
Host: vpn.example.com
User-Agent: Pulse-Secure/22.2.1.1295 (Polytunnel 0.1.1)
Content-Type: EAP
Upgrade: IF-T/TLS 1.0
Content-Length: 0
```

The path is the profile's sign-in URL path (`vpn.example.com/staff` sends `GET /staff`). The
server answers `101 Switching Protocols`; anything else (a redirect to a web sign-in page,
say) stops with a message.

From then on the connection carries IF-T messages: a 16-byte header (vendor in the low 24
bits of the first word, message type, length with the header, and the sender's sequence
number from 0), then the body. Vendors: `0x5597` (TCG) and `0x0a4c` (Juniper). The client
offers versions 2 to 2 (`00 01 02 02`, type 1); the server picks one (type 2).

Servers withhold IPv6 from clients that do not look like the official one, so the default
user agent names it; the profile's Identity setting can change it.

## 2. Sign-in: EAP inside IF-T

The client sends its name (Juniper `0x88`: `clientHostName=… clientCapabilities={}`), the
server sends an authentication challenge (TCG type 5) naming the Juniper authentication type
(`00 0a 4c 01`), and every client answer is TCG type 6 with that same prefix and an EAP packet:

1. EAP identity `anonymous`.
2. The server's first request (Juniper expanded EAP type, subtype 1) carries attributes about
   itself. The client answers with its OS, its user agent and, when coming back, the session
   cookie.
3. Then a loop of requests until the server sends the session cookie (attribute `0xd53`). The
   client acknowledges it with an empty attribute list, and the server sends EAP success
   (TCG type 7).

The attributes use the Diameter layout: code, flags (`0x80` vendor, `0x40` mandatory),
24-bit length, the vendor `0x583` when flagged, and the value padded to 4 bytes. What the
loop can ask:

| Attributes | Question | Answer |
| --- | --- | --- |
| `0xd4e` realm list (or `0xd4f`) | Which realm | `0xd50` with the realm |
| `0xd51` role list | Which role | `0xd52` with the role |
| `0xd7b` notice | Nothing: shown, then `0xd7c` = 1 | |
| EAP-Message (79) with Juniper password (subtype 2), `01` ask / `81` again | Username and password | `0xd6d` username, EAP-Message with the password |
| EAP-Message with GTC (type 6) | A one-time code | EAP-Message with the code |
| `0xd65` sessions | Too many sessions: which to end | `0xd69` with the session id |
| `0xd60` failure | `0x0d` locked out, `0x0e` certificate needed: stops | |

`0xd73` (the prompt mode) marks a later step: the labels then come from `0xd82`/`0xd83`
instead of `0xd80`/`0xd81`, and modes 3 and 15 ask for the password alone. The window and
the command line take the profile's realm and role without asking (each once), the saved
password the first time, and the authenticator token's code for the first code question.

The role choice: the public notes call the `0xd51` list a "region". Polytunnel treats it as
the role list that servers show after the password when a user has several roles; this has
not been checked against a real server.

Not done yet, each with a message that says so: certificates inside the sign-in (EAP-TTLS,
EAP type 21; a client certificate on the TLS connection itself works), single sign-on, the
host checker (Juniper subtype 3), and changing an expired password.

## 3. Coming back with the cookie

The app signs in on a connection of its own and hands the cookie (`DSID`) to the service,
which opens a new connection and runs the same exchange with the cookie in step 2. A server
that still has the session skips the questions and sends the cookie again; any question
means it no longer takes the session, and the connection fails with "connect again to sign
in". A dropped tunnel comes back the same way, for as long as the profile's "Keep
reconnecting for" allows.

`polytunnel auth` prints the cookie as `DSID=…` for `openconnect --protocol=pulse`.

## 4. Configuration

After EAP success the server sends Juniper type 1 messages, then `0x8f` (end of
configuration). Offsets count from the start of the message, header included.

* Settings: `0x2c20f000` at `0x20` (`0x2e20f000` on newer servers, which put attribute
  blocks before the routes). The routes block (`2e00`, its length, the count) lists IPv4
  ranges: `07000010` through the tunnel, `f1000010` kept outside; no route means everything.
  Then attributes, each a 2-byte type, 2-byte length and value: `0001` address, `0002`
  netmask, `0003` DNS, `0008` IPv6 address and prefix, `000a` IPv6 DNS, `000f`/`0010` IPv6
  routes in and out, `4005` MTU, `4006` DNS domains, `4010` ESP cipher (`2` AES-128-CBC, `5`
  AES-256-CBC), `4011` ESP HMAC (`1` MD5, `2` SHA-1, `3` SHA-256), `4012`/`4013` lifetimes,
  `4016` ESP port, `4017` fallback time, `4024` IPv6 and IPv4 both over ESP.
* ESP keys: `0x21202400` at `0x20`, the server's SPI (little-endian) at `0x34`, the length of
  the secrets (64) at `0x38`, then the secrets: the encryption key, the HMAC key, zeros.

When ESP is used, the client answers with its own SPI and fresh random keys in the same
layout, followed by a copy of the server's, and then `ncmo=1` (Juniper type 5).

## 5. The tunnel

IP packets travel as Juniper type 4 messages on the same connection. When the server offers
ESP (and the profile has UDP on and no proxy), packets also go as ESP in UDP (port 4500
unless the server says otherwise): to the server with the server's SPI and keys, from it with
the client's. AES-CBC with HMAC-MD5-96, HMAC-SHA1-96 or HMAC-SHA256-128. The client probes
with a one-byte payload (`00`, next header 4, or 41 when the UDP connection is IPv6); the
server answers with the same. Packets go over UDP once a probe is answered; when UDP goes
quiet for a minute they go back over TLS, and probes go on every 30 seconds. Without
`4024`, packets of the other address family than the UDP connection's stay on TLS.

New ESP keys during the tunnel (a rekey) are answered with new client keys; packets sealed
with the old keys are still taken for a minute.

`0x93` from the server ends the session (`errorType=6` another sign-in took over, `7` ended,
`8` idle) and is not retried. Disconnecting sends logout (Juniper `0x89`).

Not done yet: LZO-compressed ESP packets (next header 5, never asked for, so dropped) and the
older oNCP ("Juniper") protocol.
