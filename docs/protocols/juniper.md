# Juniper Network Connect (protocol notes)

Notes on the Juniper SSL VPN exchange ("Network Connect", the tunnel OpenConnect calls `nc`)
as implemented in `crates/polytunnel-juniper` and `crates/polytunnel-daemon/src/juniper.rs`.
Written from public protocol descriptions (OpenConnect's documentation and protocol notes,
read for facts only), RFC 4303 (ESP), RFC 3602 (AES-CBC), RFC 2403 and 2404 (HMAC-MD5-96,
HMAC-SHA1-96). It is tested against local fakes only. All names and values below are
examples.

## 1. Sign-in (web forms)

The sign-in is the server's web page. Polytunnel starts at the server address (or the
sign-in URL the profile names, `https://vpn.example.com/staff`), follows redirects, and after
each answer checks for the `DSID` cookie: once it is there, the session is signed in. Every
request carries `NCP-Version: 3` and the profile's user agent.

The first `<form>` on each page decides what happens, by its name (or id):

* `frmLogin`: username, password, sometimes a second password (a token code), and a
  `realm` list. The profile's realm is chosen by value or by name; a realm the page doesn't
  list fails with the list. Hidden fields and check boxes go back as they are.
* `frmDefender`, `frmNextToken`: a code from a token. `frmTotpToken`: a code from an
  authenticator app. The saved authenticator token answers the first one by itself.
* `frmConfirmation`: "you are signed in elsewhere". Polytunnel continues, which ends the
  other session (and says so).
* `frmSelectRoles`: a list of roles (links). The profile's `role` is chosen by name, else the
  user picks one.
* A sign-in notice (the notice's text and a Proceed button) is shown and accepted.
* A page with no form, or a form Polytunnel doesn't know yet, stops with a message that
  names it.

A page that comes back with `p=failed`, or the same form again after it was answered, means
the answer was turned down: the user is asked again, and the saved password isn't tried
again.

Not done yet, each with a message that says so:

* **Host Checker**: a `DSPREAUTH` cookie, a `p=preauth` page or a form posting to
  `remediate.cgi`.
* **Single sign-on**: a page that posts a `SAMLRequest`, `SAMLResponse` or `formSAMLSSO`
  form elsewhere without asking anything.

Disconnecting logs out with `GET /dana-na/auth/logout.cgi` and the session's cookies.

## 2. The tunnel (oNCP over TLS)

On a new TLS connection: `POST /dana/js?prot=1&svc=4 HTTP/1.1` with the session's cookies,
`NCP-Version: 3`, `Content-Length: 256` and no body. A `200` starts the tunnel; a redirect,
`401` or `403` means the server no longer takes the session (signing in again is the only
way back).

From then on the stream carries *records*: a 2-byte little-endian length, then that many
bytes. Records don't line up with messages: a message can be cut across several records and
Polytunnel joins them. A record of length 0 followed by one byte ends the session (`01`: it
expired, `08`: idle for too long, anything else: ended by the server).

1. The client sends its computer name in one record.
2. The first byte the server sends back is a status (`00`: go on; `08`: the server wants a
   Pulse client, which this isn't).
3. The server's messages each start with a 20-byte header: six zero bytes, the type (2 bytes,
   big endian), ten bytes Polytunnel doesn't read, and the length that follows (2 bytes,
   big endian). Types: `300` data (IPv4 packets), `301` the settings, `302` ESP keys, `303`
   the client's answers.
4. The settings (`301`) are groups of attributes: each group is a 2-byte id and 4-byte
   length, each attribute inside a 2-byte id, 4-byte length and value. The ones read:
   * group 1: the tunnel address (1), netmask (2);
   * group 2: DNS servers (1), search domains (2, comma or semicolon separated);
   * group 3: routes to include (3) and exclude (4), each an address and a netmask;
   * group 4: WINS servers (1);
   * group 6: the MTU (2);
   * group 7: the server's ESP SPI (1) and 64 bytes of keys (2): the cipher key first,
     then the HMAC key;
   * group 8: ESP cipher (1: `02` AES-128-CBC, `05` AES-256-CBC), HMAC (2: `01` MD5-96,
     `02` SHA1-96), compression (3), UDP port (4), key lifetimes (5, 6), seconds before
     packets fall back to TLS (9), replay checks (10).

   Unknown groups and attributes are skipped. An exclude route of `0.0.0.0/0` is not an
   exclusion and is ignored.
5. The client answers with one record: a `303` message with the MTU and, for ESP, a `302`
   message with its own SPI and 64 bytes of fresh random keys.

Packets: each packet the client sends is one record holding a `300` message; a `300` message
from the server can hold several IPv4 packets, split by their own length field. The tunnel
is IPv4 only: IPv6 packets from the system are dropped.

A dropped TLS connection is opened again with the same session for as long as the profile's
"Keep reconnecting for" allows. The server ending the session ends the connection.

## 3. ESP over UDP

When the server sends ESP settings, the profile allows UDP and no proxy is in the way,
packets also try UDP: plain ESP (RFC 4303, no UDP-encapsulation marker) to the server's
address and the port it named.

* Keys: the client sends with the server's SPI and keys and receives with its own.
  AES-CBC with HMAC-MD5-96 or HMAC-SHA1-96.
* Probes: an ESP packet whose payload is a single zero byte, with next header IPv4. One a
  second, five at a time, then a pause of a minute. The server answers with the same.
* When the first ESP packet arrives, the client tells the server over TLS to send over ESP
  (a record `21 00` then a `303` message, group 6, attribute 1, value `01`) and sends its
  own packets over UDP from then on. TLS stays open.
* When ESP has been quiet for the server's fallback time (60 seconds if it names none), a
  probe goes out; quiet for twice as long and packets go back over TLS (the same message
  with value `00`), and ESP is probed again later.
* The server can send new keys (`302`) at any time: the client sends with them from then
  on, answers with new keys of its own, and still takes packets sealed with the old ones
  for 30 seconds.

Not done yet: compressed ESP (a server that turns compression on gets the TLS tunnel), and
IPv6 inside the tunnel. ESP sequence numbers start at 1 in Polytunnel's receive window, so a
server that numbers its first packet 0 has that one packet (a probe answer) dropped; the
next one brings ESP up.
