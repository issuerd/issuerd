// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

//! CA-signed client-certificate identity checks for RFC 8705 `tls_client_auth`.

use issuerd_core::{Client, IssuerdError};
use rustls_pki_types::CertificateDer;
use x509_parser::certificate::X509Certificate;
use x509_parser::extensions::{GeneralName, ParsedExtension};

use crate::mtls::{
    ATTR_TLS_CLIENT_AUTH_SAN_DNS, ATTR_TLS_CLIENT_AUTH_SAN_EMAIL, ATTR_TLS_CLIENT_AUTH_SAN_IP,
    ATTR_TLS_CLIENT_AUTH_SAN_URI, ATTR_TLS_CLIENT_AUTH_SUBJECT_DN,
};

#[derive(Debug, Clone, PartialEq, Eq)]
enum RegisteredIdentity {
    SubjectDn(String),
    SanDns(String),
    SanIp(std::net::IpAddr),
    SanEmail(String),
    SanUri(String),
}

pub fn verify_pki_certificate(
    client: &Client,
    certificate: &CertificateDer<'_>,
    now: i64,
) -> Result<(), IssuerdError> {
    let identity = registered_identity(client)?;
    let (_, certificate) = x509_parser::parse_x509_certificate(certificate.as_ref())
        .map_err(|_| IssuerdError::UnauthorizedClient)?;
    let now = x509_parser::time::ASN1Time::from_timestamp(now)
        .map_err(|_| IssuerdError::UnauthorizedClient)?;
    if !certificate.validity().is_valid_at(now) {
        return Err(IssuerdError::UnauthorizedClient);
    }
    let matches = match identity {
        RegisteredIdentity::SubjectDn(expected) => {
            canonical_certificate_dn(&certificate).is_ok_and(|actual| actual == expected)
        }
        RegisteredIdentity::SanDns(expected) => san_matches(&certificate, |name| match name {
            GeneralName::DNSName(actual) => actual.eq_ignore_ascii_case(&expected),
            _ => false,
        }),
        RegisteredIdentity::SanIp(expected) => san_matches(&certificate, |name| match name {
            GeneralName::IPAddress(actual) => match expected {
                std::net::IpAddr::V4(address) => *actual == address.octets(),
                std::net::IpAddr::V6(address) => *actual == address.octets(),
            },
            _ => false,
        }),
        RegisteredIdentity::SanEmail(expected) => san_matches(&certificate, |name| match name {
            GeneralName::RFC822Name(actual) => email_matches(actual, &expected),
            _ => false,
        }),
        RegisteredIdentity::SanUri(expected) => san_matches(&certificate, |name| match name {
            GeneralName::URI(actual) => uri_matches(actual, &expected),
            _ => false,
        }),
    };
    if matches {
        Ok(())
    } else {
        Err(IssuerdError::UnauthorizedClient)
    }
}

fn registered_identity(client: &Client) -> Result<RegisteredIdentity, IssuerdError> {
    let mut values = Vec::new();
    if let Some(value) = attribute(client, ATTR_TLS_CLIENT_AUTH_SUBJECT_DN) {
        values.push(RegisteredIdentity::SubjectDn(canonical_registered_dn(value)?));
    }
    if let Some(value) = attribute(client, ATTR_TLS_CLIENT_AUTH_SAN_DNS) {
        values.push(RegisteredIdentity::SanDns(value.to_string()));
    }
    if let Some(value) = attribute(client, ATTR_TLS_CLIENT_AUTH_SAN_IP) {
        values.push(RegisteredIdentity::SanIp(
            value
                .parse()
                .map_err(|_| IssuerdError::InvalidRequest("invalid SAN IP".into()))?,
        ));
    }
    if let Some(value) = attribute(client, ATTR_TLS_CLIENT_AUTH_SAN_EMAIL) {
        values.push(RegisteredIdentity::SanEmail(value.to_string()));
    }
    if let Some(value) = attribute(client, ATTR_TLS_CLIENT_AUTH_SAN_URI) {
        values.push(RegisteredIdentity::SanUri(value.to_string()));
    }
    match values.as_slice() {
        [identity] => Ok(identity.clone()),
        _ => Err(IssuerdError::InvalidRequest(
            "tls_client_auth requires exactly one subject DN or SAN identity".into(),
        )),
    }
}

fn attribute<'a>(client: &'a Client, key: &str) -> Option<&'a str> {
    client.attributes.get(key).map(String::as_str).filter(|value| !value.is_empty())
}

fn san_matches(
    certificate: &X509Certificate<'_>,
    predicate: impl Fn(&GeneralName<'_>) -> bool,
) -> bool {
    certificate.extensions().iter().any(|extension| {
        matches!(extension.parsed_extension(), ParsedExtension::SubjectAlternativeName(san)
            if san.general_names.iter().any(&predicate))
    })
}

fn email_matches(actual: &str, expected: &str) -> bool {
    match (actual.rsplit_once('@'), expected.rsplit_once('@')) {
        (Some((actual_local, actual_domain)), Some((expected_local, expected_domain))) => {
            actual_local == expected_local && actual_domain.eq_ignore_ascii_case(expected_domain)
        }
        _ => false,
    }
}

fn uri_matches(actual: &str, expected: &str) -> bool {
    let (Ok(actual), Ok(expected)) = (url::Url::parse(actual), url::Url::parse(expected)) else {
        return false;
    };
    actual.scheme().eq_ignore_ascii_case(expected.scheme())
        && actual.host_str().is_some_and(|host| {
            expected
                .host_str()
                .is_some_and(|expected_host| host.eq_ignore_ascii_case(expected_host))
        })
        && actual.port() == expected.port()
        && actual.username() == expected.username()
        && actual.password() == expected.password()
        && actual.path() == expected.path()
        && actual.query() == expected.query()
        && actual.fragment() == expected.fragment()
}

fn canonical_certificate_dn(certificate: &X509Certificate<'_>) -> Result<String, IssuerdError> {
    let mut rdns = Vec::new();
    for rdn in certificate.subject().iter() {
        let mut attributes = Vec::new();
        for attribute in rdn.iter() {
            let name = attribute.attr_type().to_id_string();
            let value = escape_dn_value(attribute.attr_value().data);
            attributes.push(format!("{name}={value}"));
        }
        attributes.sort();
        rdns.push(attributes.join("+"));
    }
    rdns.reverse();
    Ok(rdns.join(","))
}

fn canonical_registered_dn(input: &str) -> Result<String, IssuerdError> {
    split_dn(input, ',')
        .into_iter()
        .map(|rdn| {
            let mut attributes = split_dn(rdn, '+')
                .into_iter()
                .map(|attribute| {
                    let (name, value) = attribute
                        .split_once('=')
                        .filter(|(name, _)| !name.trim().is_empty())
                        .ok_or_else(|| IssuerdError::InvalidRequest("invalid subject DN".into()))?;
                    let name = canonical_attribute_name(name.trim())?;
                    let value = escape_dn_value(&unescape_dn_value(value)?);
                    Ok(format!("{name}={value}"))
                })
                .collect::<Result<Vec<_>, IssuerdError>>()?;
            attributes.sort();
            Ok(attributes.join("+"))
        })
        .collect::<Result<Vec<_>, IssuerdError>>()
        .map(|rdns| rdns.join(","))
}

fn canonical_attribute_name(name: &str) -> Result<String, IssuerdError> {
    let name = name.to_ascii_uppercase();
    let oid = match name.as_str() {
        "CN" => "2.5.4.3",
        "SN" => "2.5.4.4",
        "SERIALNUMBER" => "2.5.4.5",
        "C" => "2.5.4.6",
        "L" => "2.5.4.7",
        "ST" => "2.5.4.8",
        "STREET" => "2.5.4.9",
        "O" => "2.5.4.10",
        "OU" => "2.5.4.11",
        "T" => "2.5.4.12",
        "GN" => "2.5.4.42",
        "DC" => "0.9.2342.19200300.100.1.25",
        "UID" => "0.9.2342.19200300.100.1.1",
        "EMAILADDRESS" => "1.2.840.113549.1.9.1",
        oid if oid.split('.').all(|part| part.parse::<u32>().is_ok()) => oid,
        _ => return Err(IssuerdError::InvalidRequest("invalid subject DN attribute".into())),
    };
    Ok(oid.to_string())
}

fn split_dn(input: &str, separator: char) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut escaped = false;
    for (index, character) in input.char_indices() {
        if escaped {
            escaped = false;
        } else if character == '\\' {
            escaped = true;
        } else if character == separator {
            parts.push(&input[start..index]);
            start = index + character.len_utf8();
        }
    }
    parts.push(&input[start..]);
    parts
}

fn unescape_dn_value(input: &str) -> Result<Vec<u8>, IssuerdError> {
    let bytes = input.as_bytes();
    let mut result = Vec::with_capacity(bytes.len());
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] != b'\\' {
            result.push(bytes[index]);
            index += 1;
            continue;
        }
        if index + 2 < bytes.len() {
            if let (Some(high), Some(low)) =
                (hex_value(bytes[index + 1]), hex_value(bytes[index + 2]))
            {
                result.push((high << 4) | low);
                index += 3;
                continue;
            }
        }
        let Some(&escaped) = bytes.get(index + 1) else {
            return Err(IssuerdError::InvalidRequest("invalid subject DN escape".into()));
        };
        result.push(escaped);
        index += 2;
    }
    Ok(result)
}

fn hex_value(value: u8) -> Option<u8> {
    match value {
        b'0'..=b'9' => Some(value - b'0'),
        b'a'..=b'f' => Some(value - b'a' + 10),
        b'A'..=b'F' => Some(value - b'A' + 10),
        _ => None,
    }
}

fn escape_dn_value(bytes: &[u8]) -> String {
    let mut result = String::new();
    for (index, byte) in bytes.iter().enumerate() {
        let special = matches!(byte, b',' | b'+' | b'"' | b'\\' | b'<' | b'>' | b';')
            || *byte < 0x20
            || *byte >= 0x7f
            || (index == 0 && matches!(byte, b' ' | b'#'))
            || (index + 1 == bytes.len() && *byte == b' ');
        if special {
            result.push_str(&format!("\\{byte:02X}"));
        } else {
            result.push(char::from(*byte));
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use issuerd_core::{
        ClientAuthenticatorType, ClientId, ClientIdentifier, ClientProtocol, RealmId, Scope,
    };
    use std::collections::HashMap;

    fn client(attributes: &[(&str, &str)]) -> Client {
        Client {
            id: ClientId::new("client-uuid").unwrap(),
            realm_id: RealmId::new("realm").unwrap(),
            client_id: ClientIdentifier::new("client").unwrap(),
            name: None,
            description: None,
            enabled: true,
            protocol: ClientProtocol::OpenIdConnect,
            public_client: false,
            bearer_only: false,
            client_authenticator_type: ClientAuthenticatorType::ClientX509,
            secret: None,
            redirect_uris: vec![],
            web_origins: vec![],
            default_scopes: Scope::empty(),
            optional_scopes: Scope::empty(),
            consent_required: false,
            full_scope_allowed: true,
            service_accounts_enabled: false,
            protocol_mappers: Vec::new(),
            scope_mappings: Default::default(),
            attributes: HashMap::from_iter(
                attributes.iter().map(|(key, value)| (key.to_string(), value.to_string())),
            ),
        }
    }

    fn certificate() -> rcgen::Certificate {
        use rcgen::{DnType, SanType};
        let mut params = rcgen::CertificateParams::default();
        params.distinguished_name.push(DnType::OrganizationName, "Example Org");
        params.distinguished_name.push(DnType::CommonName, "Client, Name");
        params.subject_alt_names = vec![
            SanType::DnsName("client.example.com".try_into().unwrap()),
            SanType::IpAddress("192.0.2.1".parse().unwrap()),
            SanType::Rfc822Name("Client@example.com".try_into().unwrap()),
            SanType::URI("https://client.example.com/cb".try_into().unwrap()),
        ];
        let key = rcgen::KeyPair::generate().unwrap();
        params.self_signed(&key).unwrap()
    }

    #[test]
    fn canonical_dn_and_san_identities_match_the_certificate() {
        let certificate = certificate();
        for (key, value) in [
            (ATTR_TLS_CLIENT_AUTH_SUBJECT_DN, "O=Example Org, CN=Client\\, Name"),
            (ATTR_TLS_CLIENT_AUTH_SAN_DNS, "CLIENT.EXAMPLE.COM"),
            (ATTR_TLS_CLIENT_AUTH_SAN_IP, "192.0.2.1"),
            (ATTR_TLS_CLIENT_AUTH_SAN_EMAIL, "Client@EXAMPLE.COM"),
            (ATTR_TLS_CLIENT_AUTH_SAN_URI, "HTTPS://CLIENT.EXAMPLE.COM/cb"),
        ] {
            verify_pki_certificate(
                &client(&[(key, value)]),
                certificate.der(),
                issuerd_core::Timestamp::now().timestamp(),
            )
            .unwrap();
        }
        assert!(verify_pki_certificate(
            &client(&[(ATTR_TLS_CLIENT_AUTH_SUBJECT_DN, "CN=Client\\, Name,O=Example Org")]),
            certificate.der(),
            issuerd_core::Timestamp::now().timestamp(),
        )
        .is_err());
        assert!(verify_pki_certificate(
            &client(&[(ATTR_TLS_CLIENT_AUTH_SAN_EMAIL, "client@example.com")]),
            certificate.der(),
            issuerd_core::Timestamp::now().timestamp(),
        )
        .is_err());
        assert!(verify_pki_certificate(
            &client(&[(ATTR_TLS_CLIENT_AUTH_SAN_URI, "https://client.example.com/CB")]),
            certificate.der(),
            issuerd_core::Timestamp::now().timestamp(),
        )
        .is_err());
    }

    #[test]
    fn exactly_one_identity_is_required() {
        let certificate = certificate();
        for attributes in [
            &[][..],
            &[
                (ATTR_TLS_CLIENT_AUTH_SUBJECT_DN, "O=Example Org,CN=Client\\, Name"),
                (ATTR_TLS_CLIENT_AUTH_SAN_DNS, "client.example.com"),
            ][..],
        ] {
            assert!(verify_pki_certificate(
                &client(attributes),
                certificate.der(),
                issuerd_core::Timestamp::now().timestamp(),
            )
            .is_err());
        }
    }

    #[test]
    fn dn_attribute_names_and_hex_escapes_are_canonicalized() {
        assert_eq!(
            canonical_registered_dn("CN=Client\\2c Name,OU=two+OU=one").unwrap(),
            "2.5.4.3=Client\\2C Name,2.5.4.11=one+2.5.4.11=two"
        );
        assert_eq!(
            canonical_registered_dn("CN=\\20Leading\\20,DC=example").unwrap(),
            "2.5.4.3=\\20Leading\\20,0.9.2342.19200300.100.1.25=example"
        );
        assert!(canonical_registered_dn("not-a-dn").is_err());
    }
}
