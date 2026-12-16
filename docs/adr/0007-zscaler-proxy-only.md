# ADR 0007: Zscaler Internet Access through its PAC file only

Status: accepted

## Context

People asked for Zscaler next to the VPNs Polytunnel already speaks. Zscaler sells two
products that a client reaches in different ways:

- **Zscaler Internet Access (ZIA)** inspects web traffic to the internet.
- **Zscaler Private Access (ZPA)** reaches the company's private apps.

What we found:

- There is no open-source Zscaler client to build on or learn from.
- Zscaler's own tunnels (Z-Tunnel 2.0 for ZIA, and ZPA's) are not publicly documented.
  They need a device enrolled with company-issued credentials through the Zscaler Client
  Connector, and Zscaler's terms forbid reverse engineering its software.
- The one documented way to use ZIA without Zscaler's app is its **PAC file proxy**: the
  company publishes a PAC file, and a browser or the operating system sends web traffic to
  Zscaler's proxies as that file says. Zscaler documents this for devices that can't run its
  app.

## Decision

- Polytunnel supports **ZIA through its PAC file**, and nothing else from Zscaler: no tunnel,
  no Z-Tunnel, no ZPA, no device enrollment, no reverse-engineered protocol.
- A `zscaler` profile holds the PAC address (`https://` only), and optionally the Zscaler
  cloud's name (shown next to the check link) and the company's sign-in page (opened in the
  browser on connecting).
- "Connecting" sets the **signed-in user's own system proxy** to the PAC address:
  - Windows: WinINet's per-user settings for the LAN connection;
  - macOS: `networksetup` for each enabled network service;
  - Linux: GNOME's `gsettings` (other desktops get a message saying what to set by hand).
- The **app** does it, in the user's session. The service runs as SYSTEM (root) and must
  never change a user's proxy, so the service protocol does not change.
- The settings in place are written to a journal before anything changes. Disconnecting puts
  them back exactly and removes the journal; the tray does the same when it starts and finds a
  journal (a crash, a restart). Connecting fetches the PAC file once to check that it is one
  (it has `FindProxyForURL`).
- One connection at a time: connecting a Zscaler profile ends a VPN tunnel, and a VPN tunnel
  turns the proxy off before it comes up.
- Polytunnel never contacts Zscaler's own pages by itself. "Check" opens Zscaler's check page
  in the browser, which goes through the system proxy, only when the user clicks it.

## Consequences

- Web traffic from programs that follow the system proxy (browsers, most desktop apps) goes
  through ZIA. Programs that ignore it, and anything that is not web traffic, go directly.
- Private company apps behind ZPA stay out of reach; the form says so.
- Zscaler inspects HTTPS, so the company must install Zscaler's root certificate on the
  computer; the form says so too. Polytunnel doesn't install certificates.
- Policies that force machine-wide proxy settings (Windows `ProxySettingsPerUser`) win over
  the user's settings, and then connecting has no effect.
- The kill switch doesn't apply to these profiles: there is no tunnel to hold traffic to.
- If Zscaler documents a way to use its tunnels without its app, this can be revisited.
