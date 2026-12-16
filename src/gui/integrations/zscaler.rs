//! Zscaler Internet Access through the company's PAC file: no tunnel, the system proxy only
//! (see `docs/adr/0007-zscaler-proxy-only.md`).

use super::{ConnType, FieldId, Gateways, Integration, Section, SectionKind, field, field_help};
use crate::gui::Kind;

pub const INTEGRATION: Integration = Integration {
    id: "zscaler",
    name: "Zscaler Internet Access",
    badge: "ZS",
    summary: "Web traffic through your company's Zscaler, without the Zscaler app",
    types: &[ConnType {
        id: "pac",
        kind: Kind::Zscaler,
        name: "Zscaler Internet Access",
        full_name: "Zscaler Internet Access",
        tag: Some("Proxy only"),
        summary: "Your web browsing goes through Zscaler while connected.",
        ike2: false,
        gateways: Gateways::Ordered,
        sections: &[
            Section {
                kind: SectionKind::Basics,
                // No "Gateways": a PAC address is not a VPN server.
                fields: &[
                    field(FieldId::Name, "Name"),
                    field_help(
                        FieldId::Server,
                        "PAC address",
                        "https://pac.example.net/proxy.pac",
                        "The address IT gave you. It starts with https://.",
                    ),
                    field_help(
                        FieldId::Note,
                        "Covers web browsing only",
                        "",
                        "Private company apps (ZPA) need Zscaler's own app. Your IT team gives \
                         you the PAC address and must install Zscaler's root certificate on \
                         this PC.",
                    ),
                ],
                summary: "",
            },
            Section {
                kind: SectionKind::SignIn,
                fields: &[field_help(
                    FieldId::Realm,
                    "Sign-in page (optional)",
                    "https://",
                    "Opens in your browser when you connect, if your company signs in there.",
                )],
                summary: "",
            },
        ],
    }],
    import: None,
};
