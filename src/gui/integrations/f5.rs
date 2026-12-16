//! F5 BIG-IP (Access Policy Manager's network access, often called the F5 SSL VPN); servers
//! tried in order.

use super::{ConnType, FieldId, Gateways, Integration, Section, SectionKind, field, field_help};
use crate::gui::Kind;

pub const INTEGRATION: Integration = Integration {
    id: "f5",
    name: "F5 BIG-IP",
    badge: "F5",
    summary: "BIG-IP Edge Client and APM network access",
    types: &[ConnType {
        id: "f5",
        kind: Kind::F5,
        name: "BIG-IP",
        full_name: "F5 BIG-IP",
        tag: None,
        summary: "Username and password, sometimes a code. Single sign-on isn't supported yet.",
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
                        "Domain",
                        "Server decides",
                        "Only if you choose a domain when you sign in.",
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
                summary: "Proxy, network, identity",
            },
        ],
    }],
    import: None,
};
