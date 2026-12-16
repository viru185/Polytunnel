# ADR 0006: saved secrets in the OS keychain, and connection settings per profile

Status: accepted

## Context

Until now Polytunnel asked for every password, pre-shared key and one-time code each time it
connected, and nothing about a connection could be tuned: the tunnel MTU, the reconnect window,
UDP (ESP) and the routes were fixed in the engines. Other clients (OpenConnect-GUI, the vendor
clients) let people save a password, fill in authenticator codes, use a client certificate or
an organization's CA, go through a proxy and choose which networks use the VPN. People asked for
the same, per profile, with app-wide defaults.

## Decision

- **Saving is opt-in, per profile, and only in the operating system's keychain:** Windows
  Credential Manager (`CredWriteW`, generic credentials named `Polytunnel/<profile>/<item>`),
  the macOS Keychain (service `Polytunnel`) and the Secret Service on Linux (through
  `secret-tool`, the secret on standard input). Nothing secret is written to `profiles.toml`
  or `ui.toml`. With no keychain (a headless Linux machine) the switch is off and says why.
- **What can be saved:** the sign-in password or pre-shared key, an authenticator (TOTP/HOTP,
  RFC 6238/4226) secret, a certificate file's password and a proxy's user name and password.
  A HOTP counter is not secret and lives in the profile.
- **A rejected saved password is deleted** and the user is asked again, so a changed password
  never locks the account by retrying.
- **Profile settings are one shared block** (`ConnectionOptions`, `options = { … }` in the
  profile). Every field is optional; unset means the app-wide default from Settings
  (`[connections]` in `ui.toml`). Each integration's form shows only what its engine uses.
- **The service still never receives a path.** The app reads a CA or client certificate and
  sends its bytes (`TunnelOptions` in the connect request, size-limited and checked in
  `validate()`); proxy credentials travel the same way and are wiped after use.
- **The default stays as before:** no proxy, UDP on, five minutes of reconnecting, the server's
  routes. A profile without `options` connects exactly as earlier versions did.

## Consequences

- People who opt in are not asked for their password again; anyone with their Windows session
  can connect as them, which is the same trust the vendor clients and browsers ask for.
- Settings > Protection can forget every saved secret at once, and deleting or renaming a
  profile removes or moves its entries.
- Certificates from the OS certificate store are not yet supported, because the service runs
  as SYSTEM and can't read a user's store; files (PKCS#12, or PEM with an RSA key on Windows)
  are.
