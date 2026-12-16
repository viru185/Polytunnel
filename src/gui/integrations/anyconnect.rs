//! Cisco AnyConnect, which ocserv (OpenConnect VPN Server) also speaks; servers tried in order.

use super::{ConnType, FieldId, Gateways, Integration, Section, SectionKind, field, field_help};
use crate::gui::Kind;

pub const INTEGRATION: Integration = Integration {
    id: "anyconnect",
    name: "Cisco AnyConnect",
    badge: "AC",
    summary: "Cisco Secure Client, ASA, FTD or ocserv",
    types: &[ConnType {
        id: "anyconnect",
        kind: Kind::AnyConnect,
        name: "AnyConnect",
        full_name: "Cisco AnyConnect",
        tag: None,
        summary: "Username and password, sometimes a code. Also for OpenConnect servers (ocserv).",
        ike2: false,
        gateways: Gateways::Ordered,
        sections: &[
            Section {
                kind: SectionKind::Basics,
                fields: &[field(FieldId::Name, "Name")],
                summary: "",
            },
            Section {
                kind: SectionKind::Gateways,
                fields: &[field_help(
                    FieldId::GatewayList,
                    "Servers",
                    "",
                    "Tried in order when one can't be reached. A server can end with its group \
                     path (vpn.example.com/staff).",
                )],
                summary: "",
            },
            Section {
                kind: SectionKind::SignIn,
                fields: &[
                    field_help(
                        FieldId::Username,
                        "Username",
                        "",
                        "Leave empty to be asked each time.",
                    ),
                    field_help(
                        FieldId::Realm,
                        "Group",
                        "Server decides",
                        "Only if you choose a group when you sign in.",
                    ),
                    field(FieldId::SavePassword, "Save password"),
                    field(FieldId::Codes, "Authenticator codes"),
                    field(FieldId::ClientCert, "Sign-in certificate"),
                ],
                summary: "",
            },
            Section {
                kind: SectionKind::Security,
                fields: &[
                    field(FieldId::TrustedCertificates, "Trusted certificates"),
                    field(FieldId::AddPin, "Add a fingerprint"),
                    field(FieldId::CaCert, "IT's root certificate"),
                ],
                summary: "",
            },
            Section {
                kind: SectionKind::Advanced,
                fields: &[
                    field(FieldId::Network, "Network"),
                    field(FieldId::Identity, "Identity"),
                ],
                summary: "UDP, proxy, network, identity",
            },
        ],
    }],
    import: None,
};
