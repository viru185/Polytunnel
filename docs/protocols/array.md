# Array Networks AG SSL VPN (protocol notes, experimental)

Notes on the Array Networks SSL VPN exchange (the tunnel OpenConnect calls `array`) as
implemented in `crates/polytunnel-array` and `crates/polytunnel-daemon/src/array.rs`.
Written from public protocol descriptions (OpenConnect's documentation and protocol notes,
read for facts only). The protocol is not documented by its vendor, and Polytunnel's
support is tested against local fakes only: it is marked **experimental** in the window. All
names and values below are examples.

## 1. Sign-in

1. Unless the profile names a sign-in method, Polytunnel reads the sign-in page's script,
   `GET /prx/000/http/localhost/an_login.js`. It lists the server's methods as
   `var _AN_aaa_method = [{"name": "LocalDB", ...}, ...]` and the default one as
   `var _AN_aaa_method_idx = N`. No script or no list: the method is left empty for the
   server to decide (and a refused sign-in says to set the profile's method).
2. `POST /prx/000/http/localhost/login` with the form fields `method`, `uname` and `pwd`.
   Redirects are followed (on the same server only) with the cookies the server sets.
3. Signed in: the last answer is `200` with a page, and one of the cookies is named
   `ANsession...`. Every cookie the server set goes to the tunnel. Anything else is a refused
   sign-in; the window asks again (up to three times).

Not done yet: any sign-in step after the password (codes, certificates).

Disconnecting closes the tunnel, then logs out with `GET /prx/000/http/localhost/logout`
and the session's cookies.

## 2. The tunnel (TLS)

On a new TLS connection:

```
GET /vpntunnel HTTP/1.1
Host: vpn.example.com
Cookie: ANsession...=...
appid: SSPVPN
clientid: <id>
cpuid: <id>
hostname: <computer name>
payload-ip-version: 6
x-devtype: 6
```

The id is 16 random bytes, written as `XXXXXXXX-XXXX-XXXX-XXXX-XXXXXXXXXXXX`; Polytunnel makes
one per connection and sends the same one when the tunnel comes back. `200` or `201` (with
any body read and set aside) starts the tunnel. A redirect (the server sends a session it
doesn't know to its sign-in pages), `401` or `403` means the session is gone: signing in
again is the only way back.

Then two settings exchanges. Each request is a fixed block of bytes; each answer is a 16-byte
header and one JSON object (Polytunnel reads the object as it arrives, however TLS cuts it,
and skips zero bytes or whitespace after it):

1. `50` and 15 zero bytes: the tunnel's options. Read: `keepalive_interval` (seconds) and
   `allow_speed_tunnel` (the UDP tunnel, which Polytunnel doesn't use).
2. A 48-byte block starting `54`: the network settings. Read:
   * `client_ipv4`, `client_ipv4_mask`: numbers whose bytes are the address in
     little-endian order (`10.0.0.1` is `0x0100000a`);
   * `include_network_resource`, `exclude_network_resource`: `{"ipv4": [{"ip": n, "mask":
     n}, ...]}` (an exclusion of `0.0.0.0/0` is ignored);
   * `dns_servers`: `[{"ipv4": [n, ...]}]`;
   * `search_domains`: `["corp.example.com", ...]`.

   IPv6 entries are ignored. The server names no MTU: Polytunnel uses 1400, or the
   profile's.

## 3. Packets

After the settings, the TLS stream carries IP packets back to back, with no framing: each
packet's own length field says where it ends (IPv4: bytes 2-3; IPv6: bytes 4-5 plus the
40-byte header). Zero bytes or whitespace between packets are skipped.

Among them, the server's control packets: a 20-byte IPv4 header with protocol 255 and a
type in bytes 12-13. Polytunnel takes them out of the stream and drops them. When the
server names a keepalive interval, Polytunnel sends its own control packet of type 1 after
that long without anything from the server, and gives the tunnel up (and brings it back
with the same session) after twice that long.

The tunnel is IPv4 only: IPv6 packets are dropped both ways.

Not done yet: the UDP ("speed") tunnel and its DTLS. Polytunnel never asks for it.
