# Cisco AnyConnect (protocol notes)

Notes on the AnyConnect exchange as implemented in `crates/polytunnel-anyconnect` and
`crates/polytunnel-daemon/src/anyconnect.rs`, written from the public protocol description
(draft-mavrogiannopoulos-openconnect), RFC 6347 (DTLS 1.2) and RFC 5246 (TLS 1.2), and tested
against ocserv, an independent open-source server. All names and values below are examples.

## 1. Sign-in (XML "aggregate auth")

Every request is `POST` with `X-Aggregate-Auth: 1`, `X-Transcend-Version: 1`, the platform in
`X-AnyConnect-Platform` and an XML body:

* `<config-auth client="vpn" type="init">` with the version, the device id (`win`,
  `mac-intel`, `linux-64`), and `<group-access>` (the URL signed in to). With a group:
  `<group-select>`.
* The server answers `type="auth-request"` with a `<form>`: inputs (`text`, `password`,
  `hidden`), a `group_list` select, a `<message>`, an `<error>` when the last answer was
  wrong, a `<banner>`, and an `<opaque>` block that goes back unchanged.
* The answers go back as `type="auth-reply"` with each input by name inside `<auth>`, the
  chosen group in `<group-select>`, and the opaque block.
* `type="complete"` ends it: the session token is `<session-token>`, or (ocserv) the `webvpn`
  cookie.
* Not done yet: single sign-on (`sso-v2-login`), certificate-only sign-in
  (`<client-cert-request>` with no certificate in the profile fails with a clear message) and
  the host scan (CSD). Each one stops with a message that says so.

A profile's group: when the first form's selected group isn't it, Polytunnel asks again with
`<group-select>` (once). An unknown group fails with the server's list.

## 2. The tunnel (CSTP over TLS)

`CONNECT /CSCOSSLC/tunnel HTTP/1.1` on a new TLS connection, with `Cookie: webvpn=…`,
`X-CSTP-Version: 1`, `X-CSTP-Hostname`, `X-CSTP-Base-MTU`, `X-CSTP-Address-Type`
(`IPv6,IPv4`, or `IPv4` when the profile leaves IPv6 out), `X-CSTP-MTU` when the profile sets
one, and for DTLS a fresh random `X-DTLS-Master-Secret` (48 bytes, hex) with
`X-DTLS12-CipherSuite: AES256-GCM-SHA384:AES128-GCM-SHA256`.

The `200` answer's headers carry the settings: `X-CSTP-Address`/`-Netmask`,
`X-CSTP-Address-IP6`, `X-CSTP-DNS`(`-IP6`), `X-CSTP-Default-Domain`, `X-CSTP-Split-Include`
and `-Exclude` (no include: everything goes through the tunnel), `X-CSTP-MTU`,
`X-CSTP-DPD`, `X-CSTP-Keepalive`, `X-CSTP-Banner`, and for DTLS `X-DTLS-Session-ID`,
`X-DTLS-CipherSuite`, `X-DTLS-Port`, `X-DTLS-DPD`, `X-DTLS-Keepalive`, `X-DTLS-MTU`.

After the headers, the connection carries frames: `STF` `01`, a 2-byte length, a type byte,
`00`, then the payload. Types: `00` data (an IP packet), `03`/`04` dead-peer request and
answer, `05` disconnect (a reason byte and text), `07` keepalive, `08` compressed data
(never asked for, so never expected), `09` terminate.

Polytunnel answers dead-peer requests, sends its own when the server has been quiet for the
DPD interval (and gives up when one goes unanswered for as long), and sends keepalives. A
dropped TLS connection is opened again with the same session for as long as the profile's
"Keep reconnecting for" allows; a disconnect or terminate frame from the server ends the
connection. Disconnecting sends a disconnect frame, then the logout (`type="logout"`).

## 3. DTLS 1.2 by session resumption

AnyConnect doesn't run a full DTLS handshake: the client chose the master secret in the
`CONNECT`, and the server named the session id and cipher. The client sends a ClientHello on
UDP that resumes that session (session id, the one cipher, an empty cookie first; a
HelloVerifyRequest's cookie is sent back), the server answers ServerHello,
ChangeCipherSpec, Finished, and the client answers ChangeCipherSpec, Finished. Keys come from
the TLS 1.2 PRF over the master secret and both randoms. Records are AES-GCM (128 or 256) with
the explicit 8-byte nonce, and a 64-record replay window.

Inside DTLS, each record is one byte of type (as above) and the payload: `00` + IP packet,
`03`/`04` dead-peer, `07` keepalive, `05` disconnect. While DTLS works, packets go over UDP;
when it stops answering, they go back over the TLS connection, which stays open. DTLS is off
when the profile turns UDP off and whenever a proxy is in the way.

Not done yet: DTLS 1.0 (`X-DTLS-CipherSuite` without 1.2), the PSK-NEGOTIATE variant,
compression, and Cisco's "STRAP" key exchange.
