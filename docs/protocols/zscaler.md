# Zscaler Internet Access (PAC file proxy)

Notes on Polytunnel's Zscaler profiles, implemented in `src/zscaler.rs` and `src/sysproxy/`.
There is no tunnel and no Zscaler protocol here: only the company's PAC file and the user's own
system proxy. Why it stops there is in [ADR 0007](../adr/0007-zscaler-proxy-only.md). All
names and addresses below are examples.

## 1. The profile

```toml
[profile.web]
type = "zscaler"
pac-url = "https://pac.example.net/org/proxy.pac"   # from IT; https only
cloud = "cloud.example.net"                          # optional: shown next to "Check"
sign-in-url = "https://login.example.com/start"      # optional: opened on connecting
```

The address may be typed without `https://`; the form adds it. Other schemes, user names in
the address, spaces and quotes are refused. The shared `options` table is accepted like in
every profile, but a proxy uses none of it.

## 2. Connecting

1. If the service has a VPN tunnel on (or on its way), it is asked to disconnect, and
   connecting waits for it (up to 15 seconds): one connection at a time.
2. The PAC file is fetched once over HTTPS, checked by the system's trust store. Up to three
   redirects are followed, to `https://` addresses only. The answer must be `200` and contain
   `FindProxyForURL`; otherwise nothing changes and the error says why.
3. The current proxy settings are written to the journal (section 4), then the system proxy is
   set to the PAC address (section 3). A change that fails half-way is undone.
4. The sign-in page, if the profile has one, opens in the default browser. If it can't open,
   the address is shown instead; the connection stays.
5. The window and the tray show "Connected", with "Web traffic goes through Zscaler (proxy)".

Cancelling before step 3 changes nothing; cancelling during it puts the settings back.

## 3. The system proxy, per system

| System | What is set | What is saved and put back |
|---|---|---|
| Windows | WinINet, the LAN connection of the signed-in user: `InternetSetOptionW` with `INTERNET_OPTION_PER_CONNECTION_OPTION`: `INTERNET_PER_CONN_FLAGS` = `PROXY_TYPE_DIRECT \| PROXY_TYPE_AUTO_PROXY_URL` and `INTERNET_PER_CONN_AUTOCONFIG_URL`, then `INTERNET_OPTION_SETTINGS_CHANGED` and `INTERNET_OPTION_REFRESH` so running programs read them again | The flags (read with `INTERNET_PER_CONN_FLAGS_UI`, or `_FLAGS` on old systems) and the automatic configuration address |
| macOS | For every enabled network service (`networksetup -listallnetworkservices`): `-setautoproxyurl <service> <url>` and `-setautoproxystate <service> on`. macOS may ask for an administrator's password | Each service's address and state (`-getautoproxyurl`) |
| Linux | `gsettings set org.gnome.system.proxy autoconfig-url '<url>'` and `mode 'auto'`. Without `gsettings`, connecting stops with a message saying what to set by hand | `mode` and `autoconfig-url` exactly as `gsettings get` prints them |

Manual proxies and automatic detection are off while connected (on Windows by the flags), so
nothing wins over the PAC file; they come back with the rest. On macOS, a service that had no
automatic proxy address gets its setting turned off again (some versions refuse to clear the
address itself).

## 4. The journal and crash safety

The journal is `proxy-journal.json` in the per-user local data folder (`%LOCALAPPDATA%\Polytunnel`,
`~/.local/share/Polytunnel`, `~/Library/Application Support/Polytunnel`), never in a roaming
profile. It holds the profile's name, the PAC address, when it was connected, and the settings
to put back. It is written (to a temporary file, then renamed) before anything changes and
removed after the settings are back.

- **Disconnect** (window, tray, `polytunnel disconnect`, Quit): the settings go back from the
  journal and it is removed. If they can't be put back, it stays for the next try.
- **The tray starts and finds a journal**: Polytunnel stopped while connected (a crash, a
  restart, an update), so the settings go back the same way.
- **Connecting a second Zscaler profile** keeps the journal's settings: those are the user's
  own, not the first profile's.
- **A journal that can't be read** is never overwritten or removed; connecting and
  disconnecting say where it is.

## 5. Status

The service knows nothing about this connection. While the journal exists and the service has
no tunnel on, the window, the tray and `polytunnel status` show it as connected: the profile,
the PAC file's server, since when, and the transport `proxy`. A tunnel the service has on is
shown instead.

## 6. Checking

"Check" (on Home, while connected) opens `https://ip.zscaler.com` in the default browser. The
browser follows the system proxy, so Zscaler's page says whether the traffic goes through
Zscaler and which cloud. Polytunnel never opens or fetches it by itself.

## 7. Command line

```sh
polytunnel connect web     # checks the PAC file, sets the proxy, opens the sign-in page
polytunnel status          # Web traffic goes through Zscaler (proxy) (web).
polytunnel disconnect      # puts the previous proxy settings back
```

`polytunnel auth web` is refused: there is no VPN sign-in to hand to another client.

## 8. Not covered

- Private company apps (ZPA) and Zscaler's tunnels.
- Traffic from programs that ignore the system proxy, and anything that is not web traffic.
- Zscaler's root certificate: IT must install it, or HTTPS sites show certificate errors.
- Windows dial-up and VPN connection entries (only the LAN settings change), and
  machine-wide proxy policies, which win over the user's settings.
- Linux desktops other than GNOME's settings (KDE and others read their own).
