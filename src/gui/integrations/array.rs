//! Array Networks AG SSL VPN (experimental); servers tried in order.

use super::{ConnType, FieldId, Gateways, Integration, Section, SectionKind, field, field_help};
use crate::gui::Kind;

pub const INTEGRATION: Integration = Integration {
    id: "array",
    name: "Array Networks",
    badge: "AN",
    summary: "Array AG SSL VPN · experimental",
    types: &[ConnType {
        id: "array",
        kind: Kind::Array,
        name: "SSL VPN",
        full_name: "Array Networks SSL VPN",
        tag: Some("Experimental"),
        summary: "Username and password.",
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
                    "Tried in order when one can't be reached.",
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
                        "Sign-in method",
                        "Server decides",
                        "Only if your server has more than one way to sign in.",
                    ),
                    field(FieldId::SavePassword, "Save password"),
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
                summary: "Proxy, network, identity",
            },
        ],
    }],
    import: None,
};
