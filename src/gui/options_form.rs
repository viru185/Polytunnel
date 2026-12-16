//! The profile form's connection settings (saved password, authenticator codes, client
//! certificate, CA, network and identity), as text the form edits, and the secrets changed
//! in the form, which go to the keychain when the profile is saved.

use std::net::IpAddr;

use polytunnel_core::Secret;
use polytunnel_core::options::{
    ConnectionOptions, MAX_ROUTES, OtpToken, ProxyMode, ProxyUrl, check_mtu, parse_network,
    split_networks,
};

use super::Kind;
use crate::keychain::{self, Item, Keychain};

/// What a kind of profile can use (the form shows only these).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    /// The server's UDP transport (ESP, DTLS) can be turned off.
    pub udp: bool,
    /// Its connections are TLS: proxy, client certificate, CA, server name, user agent.
    pub tls: bool,
    /// A fixed server address (one server: not GlobalProtect's portal and gateways).
    pub server_ip: bool,
    /// The computer name is sent to the server.
    pub hostname: bool,
}

pub fn caps(kind: Kind) -> Caps {
    match kind {
        Kind::GlobalProtect => Caps {
            udp: true,
            tls: true,
            server_ip: false,
            hostname: true,
        },
        Kind::FortinetSsl => Caps {
            udp: false,
            tls: true,
            server_ip: true,
            hostname: false,
        },
        Kind::FortinetIpsec => Caps {
            udp: false,
            tls: false,
            server_ip: false,
            hostname: false,
        },
        Kind::AnyConnect => Caps {
            udp: true,
            tls: true,
            server_ip: true,
            hostname: true,
        },
        // Only the system proxy changes: nothing to tune.
        Kind::Zscaler => Caps {
            udp: false,
            tls: false,
            server_ip: false,
            hostname: false,
        },
        Kind::F5 => Caps {
            udp: false,
            tls: true,
            server_ip: true,
            hostname: true,
        },
        Kind::Pulse => Caps {
            udp: true,
            tls: true,
            server_ip: true,
            hostname: true,
        },
        Kind::Juniper => Caps {
            udp: true,
            tls: true,
            server_ip: true,
            hostname: true,
        },
        Kind::Array => Caps {
            udp: false,
            tls: true,
            server_ip: true,
            hostname: true,
        },
    }
}

/// A secret changed in the form: set (`Some`) or removed (`None`) on save.
#[derive(Debug, Clone, PartialEq)]
pub struct Pending {
    pub item: Item,
    pub value: Option<Secret>,
}

/// The connection settings being edited.
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OptionsForm {
    pub save_password: bool,
    pub otp: Option<OtpToken>,
    pub client_cert: String,
    /// Typed in the form; saved in the keychain on save.
    pub cert_password: String,
    pub ca_file: String,
    pub ca_only: bool,
    pub legacy_tls: bool,
    pub udp: Option<bool>,
    pub proxy: Option<ProxyMode>,
    pub proxy_url: String,
    pub proxy_user: String,
    pub proxy_password: String,
    pub mtu: String,
    pub ipv6: Option<bool>,
    /// "Only these" networks instead of the server's.
    pub own_routes: bool,
    pub routes: String,
    pub exclude_routes: String,
    pub reconnect_for: Option<u32>,
    pub user_agent: String,
    pub hostname: String,
    pub server_ip: String,
    pub sni: String,
    /// Secrets changed in the form (the codes dialog), applied when the profile is saved.
    pub pending: Vec<Pending>,
    /// What the keychain holds for the profile when the form opened.
    pub saved: Saved,
    /// "Add a fingerprint" is open, with its two fields.
    pub adding_pin: Option<(String, String)>,
}

/// What is saved for the profile (shown, never the values).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct Saved {
    pub password: bool,
    pub otp: bool,
    pub cert_password: bool,
    pub proxy: bool,
}

impl Saved {
    pub fn read(keychain: &dyn Keychain, profile: Option<&str>) -> Saved {
        let Some(name) = profile else {
            return Saved::default();
        };
        let has = |item| keychain::load(keychain, name, item).is_some();
        Saved {
            password: has(Item::Password),
            otp: has(Item::Otp),
            cert_password: has(Item::CertPassword),
            proxy: has(Item::Proxy),
        }
    }
}

fn text(v: &Option<String>) -> String {
    v.clone().unwrap_or_default()
}

fn opt(s: &str) -> Option<String> {
    Some(s.trim().to_string()).filter(|s| !s.is_empty())
}

impl OptionsForm {
    pub fn from_options(o: &ConnectionOptions, saved: Saved) -> Self {
        OptionsForm {
            save_password: o.save_password,
            otp: o.otp.clone(),
            client_cert: text(&o.client_cert),
            cert_password: String::new(),
            ca_file: text(&o.ca_file),
            ca_only: o.ca_only,
            legacy_tls: o.legacy_tls,
            udp: o.udp,
            proxy: o.proxy,
            proxy_url: text(&o.proxy_url),
            proxy_user: String::new(),
            proxy_password: String::new(),
            mtu: o.mtu.map(|m| m.to_string()).unwrap_or_default(),
            ipv6: o.ipv6,
            own_routes: !o.routes.is_empty(),
            routes: o.routes.join(", "),
            exclude_routes: o.exclude_routes.join(", "),
            reconnect_for: o.reconnect_for,
            user_agent: text(&o.user_agent),
            hostname: text(&o.hostname),
            server_ip: o.server_ip.map(|ip| ip.to_string()).unwrap_or_default(),
            sni: text(&o.sni),
            pending: Vec::new(),
            saved,
            adding_pin: None,
        }
    }

    /// The settings to save; what the kind can't use is dropped.
    pub fn to_options(&self, kind: Kind) -> Result<ConnectionOptions, String> {
        let caps = caps(kind);
        let mtu = match self.mtu.trim() {
            "" => None,
            m => {
                let mtu: u16 = m
                    .parse()
                    .map_err(|_| "Packet size (MTU): use a number, or leave it empty.")?;
                check_mtu(mtu).map_err(|e| format!("Packet size (MTU): {e}"))?;
                Some(mtu)
            }
        };
        let networks = |label: &str, list: &str| -> Result<Vec<String>, String> {
            let list = split_networks(list);
            if list.len() > MAX_ROUTES {
                return Err(format!("{label}: at most {MAX_ROUTES} networks."));
            }
            for n in &list {
                if parse_network(n).is_none() {
                    return Err(format!(
                        "{label}: '{n}' is not a network (like 10.0.0.0/8 or 192.0.2.7)."
                    ));
                }
            }
            Ok(list)
        };
        let routes = if self.own_routes {
            let routes = networks("Traffic through the VPN", &self.routes)?;
            if routes.is_empty() {
                return Err(
                    "Traffic through the VPN: list the networks, or let the server decide.".into(),
                );
            }
            routes
        } else {
            Vec::new()
        };
        let exclude_routes = networks("Keep outside the VPN", &self.exclude_routes)?;
        let proxy = self.proxy.filter(|_| caps.tls);
        let proxy_url = match proxy {
            Some(ProxyMode::Manual) => {
                let url = opt(&self.proxy_url).ok_or("Proxy: enter the proxy's address.")?;
                ProxyUrl::parse(&url).map_err(|e| format!("Proxy: {e}"))?;
                Some(url)
            }
            _ => None,
        };
        let server_ip: Option<IpAddr> = match self.server_ip.trim() {
            "" => None,
            ip if caps.server_ip => Some(
                ip.parse()
                    .map_err(|_| "Server IP address: use an IPv4 or IPv6 address.")?,
            ),
            _ => None,
        };
        let sni = opt(&self.sni).filter(|_| caps.tls);
        if let Some(sni) = &sni
            && !polytunnel_core::profile::valid_host(sni)
        {
            return Err("Server name to send (SNI): use a host name.".into());
        }
        let tls = |v: Option<String>| v.filter(|_| caps.tls);
        let options = ConnectionOptions {
            save_password: self.save_password,
            otp: self.otp.clone(),
            client_cert: tls(opt(&self.client_cert)),
            ca_file: tls(opt(&self.ca_file)),
            ca_only: self.ca_only && caps.tls && !self.ca_file.trim().is_empty(),
            legacy_tls: self.legacy_tls && caps.tls,
            udp: self.udp.filter(|_| caps.udp),
            mtu,
            ipv6: self.ipv6,
            proxy,
            proxy_url,
            routes,
            exclude_routes,
            reconnect_for: self.reconnect_for,
            user_agent: tls(opt(&self.user_agent)),
            hostname: opt(&self.hostname).filter(|_| caps.hostname),
            server_ip,
            sni,
        };
        options.check()?;
        Ok(options)
    }

    /// Sets (or removes) a secret when the profile is saved.
    pub fn stage(&mut self, item: Item, value: Option<Secret>) {
        self.pending.retain(|p| p.item != item);
        self.pending.push(Pending { item, value });
    }

    /// The secrets to save for the profile now named `name`: the staged ones, the typed
    /// certificate password and proxy login; the saved password goes when saving is turned
    /// off.
    pub fn secrets_to_save(&self) -> Vec<Pending> {
        let mut out = self.pending.clone();
        if !self.cert_password.is_empty() {
            out.push(Pending {
                item: Item::CertPassword,
                value: Some(Secret::new(self.cert_password.clone())),
            });
        } else if self.client_cert.trim().is_empty() && self.saved.cert_password {
            out.push(Pending {
                item: Item::CertPassword,
                value: None,
            });
        }
        if !self.proxy_user.trim().is_empty() {
            out.push(Pending {
                item: Item::Proxy,
                value: Some(Secret::new(format!(
                    "{}:{}",
                    self.proxy_user.trim(),
                    self.proxy_password
                ))),
            });
        } else if self.proxy != Some(ProxyMode::Manual) && self.saved.proxy {
            out.push(Pending {
                item: Item::Proxy,
                value: None,
            });
        }
        if !self.save_password && self.saved.password {
            out.push(Pending {
                item: Item::Password,
                value: None,
            });
        }
        out
    }
}

/// Saves `secrets` for profile `name`; the first error, if any.
pub fn apply_secrets(
    keychain: &dyn Keychain,
    name: &str,
    secrets: &[Pending],
) -> Result<(), String> {
    let mut first_error = None;
    for p in secrets {
        let result = match &p.value {
            Some(value) => keychain::store(keychain, name, p.item, value),
            None => keychain::remove(keychain, name, p.item),
        };
        if let Err(e) = result {
            first_error.get_or_insert(e);
        }
    }
    first_error.map_or(Ok(()), Err)
}

/// "5 minutes", "1 hour", ... for reconnect times.
pub fn duration_words(seconds: u32) -> String {
    match seconds {
        s if s % 3600 == 0 => match s / 3600 {
            1 => "1 hour".into(),
            h => format!("{h} hours"),
        },
        s if s % 60 == 0 => match s / 60 {
            1 => "1 minute".into(),
            m => format!("{m} minutes"),
        },
        s => format!("{s} seconds"),
    }
}

/// The reconnect times offered.
pub const RECONNECT_CHOICES: [u32; 6] = [60, 300, 900, 3600, 4 * 3600, 24 * 3600];

#[cfg(test)]
mod tests {
    use super::*;
    use crate::keychain::Memory;

    #[test]
    fn options_round_trip_through_the_form() {
        let o = ConnectionOptions {
            save_password: true,
            mtu: Some(1300),
            ipv6: Some(false),
            proxy: Some(ProxyMode::Manual),
            proxy_url: Some("http://192.0.2.8:3128".into()),
            routes: vec!["10.0.0.0/8".into(), "192.0.2.7".into()],
            exclude_routes: vec!["10.9.0.0/16".into()],
            reconnect_for: Some(900),
            user_agent: Some("AnyConnect".into()),
            server_ip: Some("192.0.2.10".parse().unwrap()),
            sni: Some("vpn.example.test".into()),
            ca_file: Some("C:/ca.pem".into()),
            ca_only: true,
            ..ConnectionOptions::default()
        };
        let form = OptionsForm::from_options(&o, Saved::default());
        assert_eq!(form.to_options(Kind::FortinetSsl).unwrap(), o);
        // What a kind can't use is dropped.
        let ipsec = form.to_options(Kind::FortinetIpsec).unwrap();
        assert!(ipsec.proxy.is_none() && ipsec.server_ip.is_none() && ipsec.ca_file.is_none());
        assert_eq!(ipsec.mtu, Some(1300));
        let gp = form.to_options(Kind::GlobalProtect).unwrap();
        assert!(gp.server_ip.is_none());
        assert!(
            OptionsForm::default()
                .to_options(Kind::GlobalProtect)
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn mistakes_are_explained() {
        let bad = |f: OptionsForm| f.to_options(Kind::FortinetSsl).unwrap_err();
        assert!(
            bad(OptionsForm {
                mtu: "9".into(),
                ..Default::default()
            })
            .contains("MTU")
        );
        assert!(
            bad(OptionsForm {
                own_routes: true,
                routes: "10.0.0.0/33".into(),
                ..Default::default()
            })
            .contains("10.0.0.0/33")
        );
        assert!(
            bad(OptionsForm {
                proxy: Some(ProxyMode::Manual),
                ..Default::default()
            })
            .contains("Proxy")
        );
        assert!(
            bad(OptionsForm {
                server_ip: "vpn".into(),
                ..Default::default()
            })
            .contains("Server IP")
        );
    }

    #[test]
    fn secrets_are_saved_with_the_profile() {
        let keychain = Memory::default();
        keychain::store(&keychain, "office", Item::Password, &Secret::new("x")).unwrap();
        let mut form = OptionsForm::from_options(
            &ConnectionOptions {
                save_password: true,
                ..Default::default()
            },
            Saved::read(&keychain, Some("office")),
        );
        assert!(form.saved.password);
        form.save_password = false;
        form.stage(Item::Otp, Some(Secret::new("AB".repeat(8))));
        form.proxy = Some(ProxyMode::Manual);
        form.proxy_user = "a.user".into();
        form.proxy_password = ["not", "real"].join("-");
        apply_secrets(&keychain, "office", &form.secrets_to_save()).unwrap();
        assert!(keychain::load(&keychain, "office", Item::Password).is_none());
        assert!(keychain::load(&keychain, "office", Item::Otp).is_some());
        assert_eq!(
            keychain::load(&keychain, "office", Item::Proxy)
                .unwrap()
                .expose(),
            format!("a.user:{}", ["not", "real"].join("-"))
        );
        assert_eq!(duration_words(300), "5 minutes");
        assert_eq!(duration_words(3600), "1 hour");
        assert_eq!(duration_words(86400), "24 hours");
    }
}
