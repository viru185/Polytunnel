//! Juniper Network Connect (Juniper SSL VPN); servers tried in order.

use super::{ConnType, FieldId, Gateways, Integration, Section, SectionKind, field, field_help};
use crate::gui::Kind;

pub const INTEGRATION: Integration = Integration {
    id: "juniper",
    name: "Juniper",
    badge: "JN",
    summary: "Juniper SSL VPN (Network Connect)",
    types: &[ConnType {
        id: "juniper",
        kind: Kind::Juniper,
        name: "Network Connect",
        full_name: "Juniper Network Connect",
        tag: None,
        summary: "Username and password, sometimes a code from a token.",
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
                    "Tried in order when one can't be reached. A server can end with its \
                     sign-in path (vpn.example.com/staff).",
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
                        "Realm",
                        "Server decides",
                        "Only if you choose a realm when you sign in.",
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
