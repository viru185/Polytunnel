//! After the sign-in: the network access resources, a resource's tunnel settings, the
//! request that opens the tunnel and the server's answer, and the logout.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use base64::Engine;
use polytunnel_core::Secret;
use polytunnel_core::http::{Request, Response};
use polytunnel_core::xml::Element;

use crate::error::F5Error;

/// The query every XML request ends with (the version the Edge Client announces).
const XML_QUERY: &str = "outform=xml&client_version=2.0";

/// The list of network access resources.
pub fn resources_request(base: &str, cookie: &Secret) -> Request {
    Request::get(format!("{base}/vdesk/vpn/index.php3?{XML_QUERY}"))
        .header("User-Agent", &crate::login::user_agent())
        .header("Cookie", cookie.expose())
}

/// One network access resource ("favorite").
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Resource {
    /// Its full name (`/Common/vpn`).
    pub name: String,
    /// Its name as the webtop shows it.
    pub caption: String,
    /// The query that asks for its settings (`resourcename=/Common/vpn`).
    pub params: String,
}

/// Is `response` the server sending a signed-out browser back to the sign-in?
fn signed_out(response: &Response) -> bool {
    if matches!(response.status, 301 | 302 | 303 | 307 | 308) {
        let to = response.header("Location").unwrap_or_default();
        return to.contains("my.policy") || to.contains("my.logout") || to.contains("errorcode");
    }
    matches!(response.status, 401 | 403)
}

fn xml_root(response: &Response, step: &'static str, root: &str) -> Result<Element, F5Error> {
    if signed_out(response) {
        return Err(F5Error::SessionEnded);
    }
    if !response.is_success() {
        return Err(F5Error::Status {
            step,
            status: response.status,
        });
    }
    let body = response.body.trim_start();
    if body
        .get(..5)
        .is_some_and(|s| s.eq_ignore_ascii_case("<html"))
        || body
            .get(..9)
            .is_some_and(|s| s.eq_ignore_ascii_case("<!doctype"))
    {
        // A web page where XML belongs: the sign-in page again.
        return Err(F5Error::SessionEnded);
    }
    let element = Element::parse(body).map_err(|e| F5Error::BadResponse {
        step,
        detail: e.to_string(),
    })?;
    if element.name != root {
        return Err(F5Error::BadResponse {
            step,
            detail: format!("<{}> instead of <{root}>", element.name),
        });
    }
    Ok(element)
}

/// Reads the list of network access resources.
pub fn parse_resources(response: &Response) -> Result<Vec<Resource>, F5Error> {
    let root = xml_root(response, "resource list", "favorites")?;
    if root
        .attr("type")
        .is_some_and(|t| !t.eq_ignore_ascii_case("VPN"))
    {
        return Ok(Vec::new());
    }
    Ok(root
        .children_named("favorite")
        .filter_map(|f| {
            let name = f
                .text_at("name")
                .or_else(|| f.attr("id"))
                .unwrap_or_default()
                .to_string();
            let params = match f.text_at("params") {
                Some(p) => p.to_string(),
                None if !name.is_empty() => format!("resourcename={}", encode(&name)),
                None => return None,
            };
            Some(Resource {
                caption: f.text_at("caption").unwrap_or(&name).to_string(),
                name,
                params,
            })
        })
        .collect())
}

/// The resource to connect to: the profile's (by name or caption), else the first.
pub fn choose<'a>(list: &'a [Resource], want: Option<&str>) -> Result<&'a Resource, F5Error> {
    let first = list.first().ok_or(F5Error::NoResource)?;
    let Some(want) = want.map(str::trim).filter(|w| !w.is_empty()) else {
        return Ok(first);
    };
    let matches = |r: &&Resource| {
        r.name.eq_ignore_ascii_case(want)
            || r.caption.eq_ignore_ascii_case(want)
            || r.name.rsplit('/').next() == Some(want)
    };
    list.iter().find(matches).ok_or_else(|| {
        let names: Vec<&str> = list.iter().map(|r| r.caption.as_str()).collect();
        F5Error::BadResponse {
            step: "resource list",
            detail: format!(
                "the server has no network access \"{want}\" (it has {})",
                names.join(", ")
            ),
        }
    })
}

/// A resource's tunnel settings.
pub fn settings_request(base: &str, cookie: &Secret, resource: &Resource) -> Request {
    // The server's own query, kept as it is but for anything that would break the line.
    let params: String = resource
        .params
        .trim()
        .chars()
        .map(|c| match c {
            ' ' => "%20".to_string(),
            c if c.is_control() => String::new(),
            c => c.to_string(),
        })
        .collect();
    Request::get(format!(
        "{base}/vdesk/vpn/connect.php3?{params}&{XML_QUERY}"
    ))
    .header("User-Agent", &crate::login::user_agent())
    .header("Cookie", cookie.expose())
}

/// A network, as `(address, prefix length)`.
pub type Network = (IpAddr, u8);

/// A resource's tunnel settings (`connect.php3`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelSettings {
    /// `ur_Z`: names this connection to the resource.
    pub z: Secret,
    /// `Session_ID`.
    pub session_id: Secret,
    pub ipv4: bool,
    pub ipv6: bool,
    /// The server wants HDLC-like framing (RFC 1662) instead of its own.
    pub hdlc: bool,
    /// The server offers DTLS (not used yet).
    pub dtls: bool,
    pub idle_timeout_secs: Option<u32>,
    /// Everything goes through the tunnel (`UseDefaultGateway`).
    pub default_route: bool,
    pub dns: Vec<IpAddr>,
    pub dns_suffixes: Vec<String>,
    /// The networks reached through the tunnel (`LAN`), when not everything.
    pub routes: Vec<Network>,
    /// Networks kept outside (`ExcludeSubnets`).
    pub exclude_routes: Vec<Network>,
}

/// `yes`, `on`, `true` or a non-zero number.
fn flag(text: Option<&str>) -> bool {
    text.map(str::trim).is_some_and(|t| {
        ["yes", "on", "true"]
            .iter()
            .any(|w| t.eq_ignore_ascii_case(w))
            || t.parse::<i64>().is_ok_and(|n| n != 0)
    })
}

/// Is `name` `prefix` followed by digits only (`DNS0`, `LAN6_1`)?
fn numbered(name: &str, prefix: &str) -> bool {
    name.strip_prefix(prefix)
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

fn words(text: &str) -> impl Iterator<Item = &str> {
    text.split(|c: char| c.is_whitespace() || c == ',' || c == ';')
        .filter(|w| !w.is_empty())
}

/// `10.0.0.0/8`, `10.0.0.0/255.0.0.0`, `2001:db8::/32` or a lone address.
pub fn parse_network(text: &str) -> Option<Network> {
    let (addr, len) = match text.split_once('/') {
        Some((addr, len)) => (addr.trim(), Some(len.trim())),
        None => (text.trim(), None),
    };
    let addr: IpAddr = addr.parse().ok()?;
    let max = if addr.is_ipv4() { 32 } else { 128 };
    let len = match len {
        None => max,
        Some(len) => match len.parse::<u8>() {
            Ok(n) => n,
            Err(_) => {
                let mask: Ipv4Addr = len.parse().ok()?;
                let bits = u32::from(mask);
                if bits.leading_ones() + bits.trailing_zeros() != 32 || !addr.is_ipv4() {
                    return None;
                }
                bits.leading_ones() as u8
            }
        },
    };
    (len <= max).then_some((addr, len))
}

/// Reads a resource's tunnel settings.
pub fn parse_settings(response: &Response) -> Result<TunnelSettings, F5Error> {
    const STEP: &str = "tunnel settings";
    let root = xml_root(response, STEP, "favorite")?;
    let object = root.child("object").ok_or(F5Error::BadResponse {
        step: STEP,
        detail: "no <object>".into(),
    })?;
    let token = |name: &str| -> Result<Secret, F5Error> {
        object
            .text_at(name)
            .filter(|v| v.len() <= 1024 && !v.chars().any(char::is_control))
            .map(|v| Secret::new(v.to_string()))
            .ok_or(F5Error::BadResponse {
                step: STEP,
                detail: format!("no {name}"),
            })
    };
    let mut settings = TunnelSettings {
        z: token("ur_Z")?,
        session_id: token("Session_ID")?,
        ipv4: flag(object.text_at("IPV4_0")),
        ipv6: flag(object.text_at("IPV6_0")),
        hdlc: flag(object.text_at("hdlc_framing")),
        dtls: flag(object.text_at("tunnel_dtls")) && flag(object.text_at("tunnel_port_dtls")),
        idle_timeout_secs: object
            .text_at("idle_session_timeout")
            .and_then(|t| t.parse().ok()),
        default_route: false,
        dns: Vec::new(),
        dns_suffixes: Vec::new(),
        routes: Vec::new(),
        exclude_routes: Vec::new(),
    };
    for child in &object.children {
        let name = child.name.as_str();
        let text = child.text.trim();
        if numbered(name, "UseDefaultGateway") {
            settings.default_route |= flag(Some(text));
        } else if numbered(name, "DNS") || numbered(name, "DNS6_") {
            for word in words(text) {
                if let Ok(ip) = word.parse::<IpAddr>()
                    && !settings.dns.contains(&ip)
                {
                    settings.dns.push(ip);
                }
            }
        } else if numbered(name, "DNSSuffix") {
            for word in words(text) {
                let suffix = word.trim_start_matches('.').to_string();
                if !suffix.is_empty() && !settings.dns_suffixes.contains(&suffix) {
                    settings.dns_suffixes.push(suffix);
                }
            }
        } else if numbered(name, "LAN") || numbered(name, "LAN6_") {
            settings
                .routes
                .extend(words(text).filter_map(parse_network));
        } else if numbered(name, "ExcludeSubnets") || numbered(name, "ExcludeSubnets6_") {
            settings
                .exclude_routes
                .extend(words(text).filter_map(parse_network));
        }
    }
    if !settings.ipv4 && !settings.ipv6 {
        return Err(F5Error::BadResponse {
            step: STEP,
            detail: "the resource allows neither IPv4 nor IPv6".into(),
        });
    }
    Ok(settings)
}

fn encode(value: &str) -> String {
    form_urlencoded::byte_serialize(value.as_bytes()).collect()
}

fn yes(on: bool) -> &'static str {
    if on { "yes" } else { "no" }
}

/// The request that opens the tunnel, sent on a new TLS connection to `authority`
/// (`host[:port]`, as in `Host:`). `ipv6`: ask for IPv6 too (when the resource allows it).
/// `hostname`: this computer's name, which the server shows.
pub fn tunnel_request(
    authority: &str,
    settings: &TunnelSettings,
    ipv6: bool,
    hostname: &str,
    user_agent: &str,
) -> Vec<u8> {
    let hostname = base64::engine::general_purpose::STANDARD.encode(hostname.as_bytes());
    format!(
        "GET /myvpn?sess={}&hdlc_framing={}&ipv4={}&ipv6={}&Z={}&hostname={} HTTP/1.1\r\n\
         Host: {authority}\r\nUser-Agent: {user_agent}\r\n\r\n",
        encode(settings.session_id.expose()),
        yes(settings.hdlc),
        yes(settings.ipv4),
        yes(settings.ipv6 && ipv6),
        encode(settings.z.expose()),
        encode(&hostname),
    )
    .into_bytes()
}

/// The server's answer to the tunnel request (its headers; PPP follows).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct TunnelReply {
    /// `X-VPN-client-IP`: the address the server has for this client.
    pub address_v4: Option<Ipv4Addr>,
    /// `X-VPN-client-IPv6`.
    pub address_v6: Option<Ipv6Addr>,
}

/// Reads the answer's head (up to the blank line).
pub fn parse_tunnel_reply(head: &str) -> Result<TunnelReply, F5Error> {
    const STEP: &str = "tunnel";
    let mut lines = head.split("\r\n");
    let status_line = lines.next().unwrap_or_default();
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .filter(|_| status_line.starts_with("HTTP/"))
        .ok_or(F5Error::BadResponse {
            step: STEP,
            detail: "not an HTTP answer".into(),
        })?;
    match status {
        200 | 201 => {}
        // The session or the resource's ticket is no longer valid.
        401 | 403 | 504 => return Err(F5Error::SessionEnded),
        status => return Err(F5Error::Status { step: STEP, status }),
    }
    let mut reply = TunnelReply::default();
    for line in lines {
        let Some((name, value)) = line.split_once(':') else {
            continue;
        };
        let value = value.trim();
        if name.trim().eq_ignore_ascii_case("X-VPN-client-IP") {
            reply.address_v4 = value.parse().ok();
        } else if name.trim().eq_ignore_ascii_case("X-VPN-client-IPv6") {
            reply.address_v6 = value.parse().ok();
        }
    }
    Ok(reply)
}

/// Ends the session on the server.
pub fn logout_request(base: &str, cookie: &Secret) -> Request {
    Request::get(format!("{base}/vdesk/hangup.php3?hangup_error=1"))
        .header("User-Agent", &crate::login::user_agent())
        .header("Cookie", cookie.expose())
}

#[cfg(test)]
mod tests {
    use super::*;

    const FAVORITES: &str = r#"<?xml version="1.0" encoding="utf-8" ?>
<favorites type="VPN" limited="YES">
  <favorite id="/Common/staff_vpn">
    <caption>Staff VPN</caption>
    <name>/Common/staff_vpn</name>
    <params>resourcename=/Common/staff_vpn</params>
  </favorite>
  <favorite id="/Common/lab_vpn">
    <caption>Lab</caption>
    <name>/Common/lab_vpn</name>
  </favorite>
</favorites>"#;

    const SETTINGS: &str = r#"<?xml version="1.0" encoding="UTF-8" ?>
<favorite id="/Common/staff_vpn">
  <object ID="ur_Host" CLASSID="CLSID:00000000-0000-0000-0000-000000000000" WIDTH="320" HEIGHT="240">
    <ur_Z>FAKE-z-0001</ur_Z>
    <Session_ID>FAKE-session-0001</Session_ID>
    <tunnel_host0>vpn.example.com</tunnel_host0>
    <tunnel_port0>443</tunnel_port0>
    <tunnel_protocol0>https</tunnel_protocol0>
    <idle_session_timeout>900</idle_session_timeout>
    <IPV4_0>1</IPV4_0>
    <IPV6_0>yes</IPV6_0>
    <tunnel_dtls>1</tunnel_dtls>
    <tunnel_port_dtls>4433</tunnel_port_dtls>
    <DNS0>192.0.2.53</DNS0>
    <DNS1>192.0.2.54</DNS1>
    <DNS6_0>2001:db8::53</DNS6_0>
    <WINS0></WINS0>
    <DNSSuffix0>corp.example.com, lab.example.com</DNSSuffix0>
    <SplitTunneling0>2</SplitTunneling0>
    <UseDefaultGateway0>no</UseDefaultGateway0>
    <LAN0>10.11.10.10/32 10.11.1.0/255.255.255.0 bogus 198.51.100.0/24</LAN0>
    <LAN6_0>2001:db8:1::/48</LAN6_0>
    <ExcludeSubnets0>10.11.1.128/25</ExcludeSubnets0>
    <DNS_SPLIT0>*</DNS_SPLIT0>
    <hdlc_framing>no</hdlc_framing>
  </object>
</favorite>"#;

    #[test]
    fn resources_and_the_choice_among_them() {
        let list = parse_resources(&Response::new(200, FAVORITES)).unwrap();
        assert_eq!(list.len(), 2);
        assert_eq!(list[0].params, "resourcename=/Common/staff_vpn");
        assert_eq!(list[1].params, "resourcename=%2FCommon%2Flab_vpn");
        assert_eq!(choose(&list, None).unwrap().caption, "Staff VPN");
        assert_eq!(choose(&list, Some("lab")).unwrap().name, "/Common/lab_vpn");
        assert_eq!(
            choose(&list, Some("lab_vpn")).unwrap().name,
            "/Common/lab_vpn"
        );
        let e = choose(&list, Some("ops")).unwrap_err();
        assert!(e.to_string().contains("(it has Staff VPN, Lab)"), "{e}");

        let empty = parse_resources(&Response::new(
            200,
            r#"<?xml version="1.0"?><favorites type="VPN" limited="YES"></favorites>"#,
        ))
        .unwrap();
        assert_eq!(choose(&empty, None), Err(F5Error::NoResource));
        assert!(F5Error::NoResource.to_string().contains("list is empty"));

        let gone = Response::new(302, "").with_header("Location", "/my.policy");
        assert_eq!(parse_resources(&gone), Err(F5Error::SessionEnded));
        let page = Response::new(200, "<html><body>Sign in</body></html>");
        assert_eq!(parse_resources(&page), Err(F5Error::SessionEnded));
    }

    #[test]
    fn the_tunnel_settings() {
        let s = parse_settings(&Response::new(200, SETTINGS)).unwrap();
        assert_eq!(s.z.expose(), "FAKE-z-0001");
        assert_eq!(s.session_id.expose(), "FAKE-session-0001");
        assert!(s.ipv4 && s.ipv6 && s.dtls && !s.hdlc && !s.default_route);
        assert_eq!(s.idle_timeout_secs, Some(900));
        let dns: Vec<String> = s.dns.iter().map(ToString::to_string).collect();
        assert_eq!(dns, ["192.0.2.53", "192.0.2.54", "2001:db8::53"]);
        assert_eq!(s.dns_suffixes, ["corp.example.com", "lab.example.com"]);
        let routes: Vec<String> = s.routes.iter().map(|(a, l)| format!("{a}/{l}")).collect();
        assert_eq!(
            routes,
            [
                "10.11.10.10/32",
                "10.11.1.0/24",
                "198.51.100.0/24",
                "2001:db8:1::/48"
            ]
        );
        assert_eq!(s.exclude_routes, vec![("10.11.1.128".parse().unwrap(), 25)]);

        let full = SETTINGS
            .replace("<UseDefaultGateway0>no", "<UseDefaultGateway0>yes")
            .replace("<hdlc_framing>no", "<hdlc_framing>yes");
        let s = parse_settings(&Response::new(200, full)).unwrap();
        assert!(s.default_route && s.hdlc);

        let missing = SETTINGS.replace("<ur_Z>FAKE-z-0001</ur_Z>", "");
        assert!(parse_settings(&Response::new(200, missing)).is_err());
        let neither = SETTINGS
            .replace("<IPV4_0>1", "<IPV4_0>0")
            .replace("<IPV6_0>yes", "<IPV6_0>no");
        assert!(parse_settings(&Response::new(200, neither)).is_err());
    }

    #[test]
    fn networks() {
        assert_eq!(
            parse_network("10.0.0.0/255.0.0.0"),
            Some(("10.0.0.0".parse().unwrap(), 8))
        );
        assert_eq!(
            parse_network("192.0.2.7"),
            Some(("192.0.2.7".parse().unwrap(), 32))
        );
        assert_eq!(parse_network("10.0.0.0/255.0.255.0"), None);
        assert_eq!(parse_network("10.0.0.0/33"), None);
        assert_eq!(parse_network("2001:db8::/255.0.0.0"), None);
    }

    #[test]
    fn the_tunnel_request_and_answer() {
        let s = parse_settings(&Response::new(200, SETTINGS)).unwrap();
        let request = String::from_utf8(tunnel_request(
            "vpn.example.com",
            &s,
            false,
            "laptop",
            "Mozilla/5.0",
        ))
        .unwrap();
        assert_eq!(
            request,
            "GET /myvpn?sess=FAKE-session-0001&hdlc_framing=no&ipv4=yes&ipv6=no&Z=FAKE-z-0001\
             &hostname=bGFwdG9w HTTP/1.1\r\nHost: vpn.example.com\r\nUser-Agent: Mozilla/5.0\r\n\r\n"
        );
        let request = String::from_utf8(tunnel_request("h", &s, true, "pc?", "a")).unwrap();
        assert!(request.contains("&ipv6=yes&"), "{request}");
        assert!(request.contains("&hostname=cGM%2F "), "{request}");

        let reply = parse_tunnel_reply(
            "HTTP/1.0 201 Created\r\nX-VPN-client-IP: 10.11.1.2\r\nx-vpn-client-ipv6: \
             2001:db8::2\r\nX-VPN-server-IP: 10.11.1.1\r\n\r\n",
        )
        .unwrap();
        assert_eq!(reply.address_v4, Some("10.11.1.2".parse().unwrap()));
        assert_eq!(reply.address_v6, Some("2001:db8::2".parse().unwrap()));
        assert_eq!(
            parse_tunnel_reply("HTTP/1.1 504 Gateway Timeout\r\n\r\n"),
            Err(F5Error::SessionEnded)
        );
        assert!(parse_tunnel_reply("HTTP/1.1 500 Oops\r\n\r\n").is_err());
        assert!(parse_tunnel_reply("garbage").is_err());
    }

    #[test]
    fn requests_carry_the_session() {
        let cookie = Secret::new("MRHSession=FAKE01");
        let r = logout_request("https://vpn.example.com", &cookie);
        assert_eq!(
            r.url,
            "https://vpn.example.com/vdesk/hangup.php3?hangup_error=1"
        );
        assert!(
            r.headers
                .contains(&("Cookie".into(), "MRHSession=FAKE01".into()))
        );
        let r = resources_request("https://vpn.example.com", &cookie);
        assert_eq!(
            r.url,
            "https://vpn.example.com/vdesk/vpn/index.php3?outform=xml&client_version=2.0"
        );
        let resource = Resource {
            name: "/Common/a b".into(),
            caption: "A".into(),
            params: "resourcename=/Common/a b".into(),
        };
        let r = settings_request("https://vpn.example.com", &cookie, &resource);
        assert_eq!(
            r.url,
            "https://vpn.example.com/vdesk/vpn/connect.php3?resourcename=/Common/a%20b\
             &outform=xml&client_version=2.0"
        );
    }
}
