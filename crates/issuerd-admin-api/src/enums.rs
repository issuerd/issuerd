// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// Dynamic enum value listings backing /admin/enums/* and serverinfo.

use std::sync::Arc;

use axum::{
    extract::{Extension, State},
    Json,
};

use crate::auth::{require_roles, AdminAuth};
use crate::dto::{EnumValueRepresentation, ServerInfoRepresentation};
use crate::error::AdminApiError;
use crate::state::AdminApiState;

// ---------------------------------------------------------------------------
// Data builders
// ---------------------------------------------------------------------------

fn protocols() -> Vec<EnumValueRepresentation> {
    vec![
        EnumValueRepresentation {
            id: "openid-connect".to_string(),
            name: "OpenID Connect".to_string(),
            description: Some("OIDC/OAuth2 protocol".to_string()),
        },
        EnumValueRepresentation {
            id: "saml".to_string(),
            name: "SAML 2.0".to_string(),
            description: Some("Security Assertion Markup Language".to_string()),
        },
    ]
}

fn ssl_required() -> Vec<EnumValueRepresentation> {
    vec![
        EnumValueRepresentation {
            id: "none".to_string(),
            name: "None".to_string(),
            description: Some("SSL is not required".to_string()),
        },
        EnumValueRepresentation {
            id: "external".to_string(),
            name: "External requests".to_string(),
            description: Some("SSL required for external requests".to_string()),
        },
        EnumValueRepresentation {
            id: "all".to_string(),
            name: "All requests".to_string(),
            description: Some("SSL required for all requests".to_string()),
        },
    ]
}

fn event_types() -> Vec<EnumValueRepresentation> {
    vec![
        ("login", "Login", "Successful user login"),
        ("login_error", "Login Error", "Failed user login"),
        ("register", "Register", "Successful user registration"),
        ("register_error", "Register Error", "Failed user registration"),
        ("logout", "Logout", "User logout"),
        ("logout_error", "Logout Error", "Failed logout"),
        ("code_to_token", "Code to Token", "Authorization code exchanged for tokens"),
        ("code_to_token_error", "Code to Token Error", "Failed code exchange"),
        ("client_login", "Client Login", "Successful client authentication"),
        ("client_login_error", "Client Login Error", "Failed client authentication"),
        ("refresh_token", "Refresh Token", "Token refresh"),
        ("refresh_token_error", "Refresh Token Error", "Failed token refresh"),
        ("token_exchange", "Token Exchange", "Successful RFC 8693 token exchange"),
        ("token_exchange_error", "Token Exchange Error", "Failed RFC 8693 token exchange"),
        ("ciba_auth", "CIBA Auth", "CIBA backchannel authentication request accepted"),
        (
            "ciba_auth_error",
            "CIBA Auth Error",
            "CIBA backchannel authentication request or approval submission rejected",
        ),
        ("ciba_approve", "CIBA Approve", "CIBA request approved by the user"),
        ("ciba_deny", "CIBA Deny", "CIBA request denied by the user"),
        ("invalid_signature", "Invalid Signature", "Token with invalid signature"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn event_listeners() -> Vec<EnumValueRepresentation> {
    vec![EnumValueRepresentation {
        id: "logging".to_string(),
        name: "Logging".to_string(),
        description: Some(
            "Writes events to the server log via tracing; the built-in default listener"
                .to_string(),
        ),
    }]
}

fn credential_types() -> Vec<EnumValueRepresentation> {
    vec![
        ("password", "Password", "Password-based credential"),
        ("totp", "TOTP", "Time-based One-Time Password"),
        ("hotp", "HOTP", "HMAC-based One-Time Password"),
        ("web_authn", "WebAuthn", "Web Authentication standard"),
        ("web_authn_passwordless", "WebAuthn Passwordless", "Passwordless WebAuthn"),
        ("kerberos", "Kerberos", "Kerberos authentication"),
        ("ssh_public_key", "SSH Public Key", "SSH public key credential"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn algorithms() -> Vec<EnumValueRepresentation> {
    vec![
        ("RS256", "RS256", "RSA with SHA-256"),
        ("RS384", "RS384", "RSA with SHA-384"),
        ("RS512", "RS512", "RSA with SHA-512"),
        ("ES256", "ES256", "ECDSA with SHA-256"),
        ("ES384", "ES384", "ECDSA with SHA-384"),
        ("ES512", "ES512", "ECDSA with SHA-512"),
        (
            "HS256",
            "HS256",
            "HMAC with SHA-256 (symmetric; not applicable to realm token signing)",
        ),
        (
            "HS384",
            "HS384",
            "HMAC with SHA-384 (symmetric; not applicable to realm token signing)",
        ),
        (
            "HS512",
            "HS512",
            "HMAC with SHA-512 (symmetric; not applicable to realm token signing)",
        ),
        ("EdDSA", "EdDSA", "Edwards-curve Digital Signature Algorithm"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn grant_types() -> Vec<EnumValueRepresentation> {
    vec![
        ("authorization_code", "Authorization Code", "OAuth2 authorization code grant"),
        ("refresh_token", "Refresh Token", "OAuth2 refresh token grant"),
        ("password", "Password", "Resource Owner Password Credentials"),
        ("client_credentials", "Client Credentials", "OAuth2 client credentials grant"),
        (
            "urn:ietf:params:oauth:grant-type:device_code",
            "Device Code",
            "OAuth2 device authorization grant",
        ),
        (
            "urn:openid:params:grant-type:ciba",
            "CIBA",
            "Client Initiated Backchannel Authentication",
        ),
        (
            "urn:ietf:params:oauth:grant-type:token-exchange",
            "Token Exchange",
            "OAuth2 token exchange",
        ),
        (
            "urn:ietf:params:oauth:grant-type:jwt-bearer",
            "JWT Bearer",
            "JWT profile for OAuth2 client authentication",
        ),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn subject_types() -> Vec<EnumValueRepresentation> {
    vec![
        (
            "public",
            "Public",
            "Every client receives the same subject identifier (the internal user id)",
        ),
        (
            "pairwise",
            "Pairwise",
            "Subject identifiers are derived per sector (OIDC Core §8); different sectors see unlinkable identifiers for the same user",
        ),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn response_types() -> Vec<EnumValueRepresentation> {
    vec![
        ("code", "Code", "Authorization code only"),
        ("id_token", "ID Token", "ID token only"),
        ("token", "Token", "Access token only (implicit)"),
        ("code id_token", "Code + ID Token", "Hybrid flow"),
        ("code token", "Code + Token", "Hybrid flow"),
        ("id_token token", "ID Token + Token", "Hybrid flow"),
        ("code id_token token", "Code + ID Token + Token", "Hybrid flow"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn response_modes() -> Vec<EnumValueRepresentation> {
    vec![
        ("query", "Query", "Parameters appended to redirect URI"),
        ("fragment", "Fragment", "Parameters in URI fragment"),
        ("form_post", "Form Post", "Parameters sent via auto-submitted HTML form"),
        ("jwt", "JWT", "JARM: signed JWT in the response type's default mode"),
        ("query.jwt", "Query JWT", "JARM: signed JWT appended to redirect URI"),
        ("fragment.jwt", "Fragment JWT", "JARM: signed JWT in URI fragment"),
        (
            "form_post.jwt",
            "Form Post JWT",
            "JARM: signed JWT sent via auto-submitted HTML form",
        ),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn requirements() -> Vec<EnumValueRepresentation> {
    vec![
        ("required", "Required", "Execution must succeed"),
        ("alternative", "Alternative", "At least one alternative must succeed"),
        ("optional", "Optional", "Execution is optional"),
        ("disabled", "Disabled", "Execution is disabled"),
        ("conditional", "Conditional", "Execution depends on condition evaluation"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn provider_ids(spiffe_enabled: bool) -> Vec<EnumValueRepresentation> {
    let mut values = vec![
        ("ldap", "LDAP", "LDAP directory server (OpenLDAP, Active Directory)"),
        ("kerberos", "Kerberos", "Kerberos / SPNEGO authentication (Unix only)"),
        // Broker-capable providers: login via an external IdP.
        ("oidc", "OpenID Connect", "Generic OIDC identity brokering"),
        ("google", "Google", "Sign in with Google"),
        ("microsoft", "Microsoft", "Sign in with a Microsoft account"),
        ("github", "GitHub", "Sign in with GitHub (userinfo-based, no ID token)"),
        ("facebook", "Facebook", "Sign in with Facebook"),
    ];
    if spiffe_enabled {
        values.push(("spiffe", "SPIFFE", "SPIFFE JWT-SVID client authentication (preview)"));
    }
    values
        .into_iter()
        .map(|(id, name, desc)| EnumValueRepresentation {
            id: id.to_string(),
            name: name.to_string(),
            description: Some(desc.to_string()),
        })
        .collect()
}

fn token_endpoint_auth_methods(spiffe_enabled: bool) -> Vec<EnumValueRepresentation> {
    let mut values = vec![
        ("client_secret_basic", "Client Secret Basic", "HTTP Basic client authentication"),
        ("client_secret_post", "Client Secret Post", "Client secret in the request form"),
        ("client_secret_jwt", "Client Secret JWT", "HMAC-signed client assertion"),
        ("private_key_jwt", "Private Key JWT", "Asymmetrically signed client assertion"),
        (
            "tls_client_auth",
            "PKI TLS Client Auth",
            "CA-validated certificate with one registered subject or SAN",
        ),
        (
            "self_signed_tls_client_auth",
            "Self-Signed TLS Client Auth",
            "Exact registered x5c certificate and matching JWK public key",
        ),
        ("none", "None", "Public client without client authentication"),
    ];
    if spiffe_enabled {
        values.push(("spiffe_jwt", "SPIFFE JWT", "Externally issued JWT-SVID (SPIFFE preview)"));
    }
    values
        .into_iter()
        .map(|(id, name, description)| EnumValueRepresentation {
            id: id.to_string(),
            name: name.to_string(),
            description: Some(description.to_string()),
        })
        .collect()
}

fn client_authenticator_types(spiffe_enabled: bool) -> Vec<EnumValueRepresentation> {
    let mut values = vec![
        ("client-secret", "Client Secret", "Authenticate with client ID and secret"),
        ("client-jwt", "Client JWT", "Authenticate with signed JWT assertion"),
        (
            "client-secret-jwt",
            "Client Secret JWT",
            "Authenticate with HMAC-signed JWT using client secret",
        ),
        ("client-x509", "Client X.509", "Authenticate with X.509 client certificate"),
    ];
    if spiffe_enabled {
        values.push((
            "federated-jwt",
            "Signed JWT — Federated (SPIFFE preview)",
            "Authenticate with an externally issued JWT-SVID and an exact SPIFFE ID mapping",
        ));
    }
    values
        .into_iter()
        .map(|(id, name, desc)| EnumValueRepresentation {
            id: id.to_string(),
            name: name.to_string(),
            description: Some(desc.to_string()),
        })
        .collect()
}

fn operation_types() -> Vec<EnumValueRepresentation> {
    vec![
        ("CREATE", "Create", "Resource was created"),
        ("UPDATE", "Update", "Resource was updated"),
        ("DELETE", "Delete", "Resource was deleted"),
        ("ACTION", "Action", "Action was performed on resource"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn prompts() -> Vec<EnumValueRepresentation> {
    vec![
        ("none", "None", "No user interaction"),
        ("login", "Login", "Force re-authentication"),
        ("consent", "Consent", "Force consent screen"),
        ("select_account", "Select Account", "Force account selection"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn resource_types() -> Vec<EnumValueRepresentation> {
    use issuerd_core::ResourceType;
    vec![
        (ResourceType::Realm, "Realm", "Realm settings"),
        (ResourceType::User, "User", "User account"),
        (ResourceType::Client, "Client", "OIDC/OAuth2 client"),
        (ResourceType::ClientScope, "Client Scope", "Client scope with protocol mappers"),
        (ResourceType::Group, "Group", "User group"),
        (ResourceType::Role, "Role", "Role definition"),
        (ResourceType::Session, "Session", "User session"),
        (
            ResourceType::IdentityProvider,
            "Identity Provider",
            "External identity provider",
        ),
        (ResourceType::UserFederation, "User Federation", "LDAP/Kerberos federation"),
        (
            ResourceType::InitialAccessToken,
            "Initial Access Token",
            "Initial access token for dynamic client registration",
        ),
    ]
    .into_iter()
    .map(|(rt, name, desc)| EnumValueRepresentation {
        id: serde_json::to_string(&rt).unwrap().trim_matches('"').to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn hash_algorithms() -> Vec<EnumValueRepresentation> {
    vec![
        ("argon2id", "Argon2id", "Argon2id password hashing"),
        ("pbkdf2", "PBKDF2", "PBKDF2 password hashing"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn auth_methods() -> Vec<EnumValueRepresentation> {
    use issuerd_core::AuthMethod;
    vec![
        (AuthMethod::Password, "Password", "Password-based authentication"),
        (AuthMethod::Spnego, "SPNEGO", "Kerberos/SPNEGO authentication"),
        (AuthMethod::Ciba, "CIBA", "Client Initiated Backchannel Authentication"),
    ]
    .into_iter()
    .map(|(am, name, desc)| EnumValueRepresentation {
        id: serde_json::to_string(&am).unwrap().trim_matches('"').to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn pkce_code_challenge_methods() -> Vec<EnumValueRepresentation> {
    use issuerd_core::PkceCodeChallengeMethod;
    // S256 only: the authorize and token endpoints reject `plain` (and a
    // challenge with no method) outright, so Plain is not advertised. The
    // core `PkceCodeChallengeMethod::Plain` variant stays for parsing
    // stored/pasted values.
    vec![(PkceCodeChallengeMethod::S256, "S256", "SHA-256 code challenge method")]
        .into_iter()
        .map(|(m, name, desc)| EnumValueRepresentation {
            id: serde_json::to_string(&m).unwrap().trim_matches('"').to_string(),
            name: name.to_string(),
            description: Some(desc.to_string()),
        })
        .collect()
}

fn jwk_use() -> Vec<EnumValueRepresentation> {
    use issuerd_core::JwkUse;
    vec![
        (JwkUse::Sig, "Signature", "Digital signature"),
        (JwkUse::Enc, "Encryption", "Key encryption"),
    ]
    .into_iter()
    .map(|(u, name, desc)| EnumValueRepresentation {
        id: serde_json::to_string(&u).unwrap().trim_matches('"').to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn jwk_key_types() -> Vec<EnumValueRepresentation> {
    use issuerd_core::JwkKty;
    vec![
        (JwkKty::Rsa, "RSA", "RSA key"),
        (JwkKty::Ec, "EC", "Elliptic Curve key"),
        (JwkKty::Oct, "OCT", "Octet sequence"),
        (JwkKty::Okp, "OKP", "Octet Key Pair"),
    ]
    .into_iter()
    .map(|(k, name, desc)| EnumValueRepresentation {
        id: serde_json::to_string(&k).unwrap().trim_matches('"').to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn ldap_vendors() -> Vec<EnumValueRepresentation> {
    vec![
        ("GENERIC", "Generic", "Standard LDAP server (OpenLDAP, 389 DS, etc.)"),
        ("ACTIVE_DIRECTORY", "Active Directory", "Microsoft Active Directory"),
        ("SAMBA", "Samba AD DC", "Samba Active Directory Domain Controller"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn ldap_search_scopes() -> Vec<EnumValueRepresentation> {
    vec![
        ("SUBTREE", "Subtree", "Search the base entry and all descendants"),
        ("ONELEVEL", "One Level", "Search immediate children only"),
        ("BASE", "Base", "Search the base entry only"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn edit_modes() -> Vec<EnumValueRepresentation> {
    vec![
        (
            "READONLY",
            "Read Only",
            "Users are imported but not written back to the provider",
        ),
        ("WRITABLE", "Writable", "Changes to users are written back to the provider"),
        ("UNSYNCED", "Unsynced", "Users are linked but not imported or synchronized"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn required_actions() -> Vec<EnumValueRepresentation> {
    vec![
        ("VERIFY_EMAIL", "Verify Email", "User must verify their email address"),
        (
            "UPDATE_PASSWORD",
            "Update Password",
            "User must choose a new password at next login",
        ),
        ("UPDATE_PROFILE", "Update Profile", "User must review and update their profile"),
        (
            "CONFIGURE_TOTP",
            "Configure OTP",
            "User must configure a one-time-password generator",
        ),
        (
            "TERMS_AND_CONDITIONS",
            "Terms and Conditions",
            "User must accept the terms and conditions",
        ),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn otp_algorithms() -> Vec<EnumValueRepresentation> {
    vec![
        ("HmacSHA1", "HMAC-SHA-1", "TOTP codes via HMAC-SHA-1 (RFC 6238 default)"),
        ("HmacSHA256", "HMAC-SHA-256", "TOTP codes via HMAC-SHA-256"),
        ("HmacSHA512", "HMAC-SHA-512", "TOTP codes via HMAC-SHA-512"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn broker_sync_modes() -> Vec<EnumValueRepresentation> {
    vec![
        ("import", "Import", "Apply mappers only when the user is first created"),
        ("force", "Force", "Re-apply mappers on every brokered login"),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn broker_client_auth_methods() -> Vec<EnumValueRepresentation> {
    vec![
        (
            "client_secret_basic",
            "Client Secret (Basic)",
            "Client credentials in the Authorization header (default)",
        ),
        (
            "client_secret_post",
            "Client Secret (POST)",
            "Client credentials in the token request body",
        ),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn idp_mapper_types() -> Vec<EnumValueRepresentation> {
    vec![
        (
            "attribute",
            "Attribute",
            "Copy a claim into a user attribute (claim, attribute)",
        ),
        (
            "role",
            "Role",
            "Assign a realm role when a claim matches (claim, claim_value, role)",
        ),
        (
            "username_template",
            "Username Template",
            "Derive the username from a template at user creation (template)",
        ),
        (
            "user-attribute-ldap-mapper",
            "User Attribute (LDAP)",
            "LDAP providers: map one LDAP attribute onto a user field or custom attribute \
             (user.attribute, ldap.attribute; optional is.mandatory.in.ldap, \
             attribute.default.value)",
        ),
        (
            "full-name-ldap-mapper",
            "Full Name (LDAP)",
            "LDAP providers: split one LDAP attribute into first/last name \
             (ldap.full.name.attribute, default cn)",
        ),
        (
            "group-ldap-mapper",
            "Group Sync (LDAP)",
            "LDAP providers: sync group memberships from the user's memberOf DNs \
             (groups.dn; optional group.name.ldap.attribute, memberof.ldap.attribute, \
             groups.include allowlist)",
        ),
        (
            "msad-user-account-control-mapper",
            "MSAD Account Control (LDAP)",
            "LDAP providers (MS AD/Samba): derive the enabled flag from userAccountControl \
             and arm UPDATE_PASSWORD when pwdLastSet is 0 (no config keys)",
        ),
    ]
    .into_iter()
    .map(|(id, name, desc)| EnumValueRepresentation {
        id: id.to_string(),
        name: name.to_string(),
        description: Some(desc.to_string()),
    })
    .collect()
}

fn mapper_types() -> Vec<EnumValueRepresentation> {
    issuerd_core::MapperType::ALL
        .iter()
        .map(|mt| EnumValueRepresentation {
            id: serde_json::to_string(mt).unwrap().trim_matches('"').to_string(),
            name: mt.label().to_string(),
            description: Some(mt.description().to_string()),
        })
        .collect()
}

/// Map locale tags to enum values. Shipped built-ins are labelled and
/// described as such; theme-supplied tags (a `messages_<locale>.json` in a
/// theme directory) fall back to the raw tag as the name with a generic
/// description.
fn locales(tags: &[String]) -> Vec<EnumValueRepresentation> {
    tags.iter()
        .map(|tag| {
            let shipped = issuerd_core::i18n::SHIPPED_LOCALES.contains(&tag.as_str());
            EnumValueRepresentation {
                id: tag.clone(),
                name: locale_label(tag).to_string(),
                description: Some(
                    if shipped {
                        "Built-in message bundle"
                    } else {
                        "Message bundle supplied by a login theme"
                    }
                    .to_string(),
                ),
            }
        })
        .collect()
}

/// Human-readable label for a shipped locale tag.
fn locale_label(tag: &str) -> &str {
    match tag {
        "en" => "English",
        "de" => "German",
        "fr" => "French",
        "pt-BR" => "Portuguese (Brazil)",
        "zh" => "Chinese",
        _ => tag,
    }
}

/// Authenticator providers registered in the plugin registry. The label is
/// each authenticator's display name; the description reuses it (the
/// `Authenticator` trait exposes no separate description).
async fn authenticators(state: &AdminApiState) -> Vec<EnumValueRepresentation> {
    let mut ids = state.plugin_registry.list_authenticator_ids();
    ids.sort();
    let mut values = Vec::with_capacity(ids.len());
    for id in ids {
        // A registry entry that fails to resolve is skipped rather than
        // failing the whole listing.
        let Ok(Some(authenticator)) = state.plugin_registry.get_authenticator(&id).await else {
            continue;
        };
        let display_name = authenticator.display_name().to_string();
        values.push(EnumValueRepresentation {
            id,
            name: display_name.clone(),
            description: Some(display_name),
        });
    }
    values
}

fn themes(names: &[String]) -> Vec<EnumValueRepresentation> {
    names
        .iter()
        .map(|name| EnumValueRepresentation {
            id: name.clone(),
            name: name.clone(),
            description: Some("Login theme".to_string()),
        })
        .collect()
}

pub async fn build_server_info(state: &AdminApiState) -> ServerInfoRepresentation {
    ServerInfoRepresentation {
        version: env!("CARGO_PKG_VERSION").to_string(),
        protocols: protocols(),
        ssl_required: ssl_required(),
        event_types: event_types(),
        event_listeners: event_listeners(),
        credential_types: credential_types(),
        algorithms: algorithms(),
        grant_types: grant_types(),
        response_types: response_types(),
        response_modes: response_modes(),
        requirements: requirements(),
        authenticators: authenticators(state).await,
        provider_ids: provider_ids(state.spiffe_enabled),
        client_authenticator_types: client_authenticator_types(state.spiffe_enabled),
        token_endpoint_auth_methods: token_endpoint_auth_methods(state.spiffe_enabled),
        operation_types: operation_types(),
        prompts: prompts(),
        resource_types: resource_types(),
        hash_algorithms: hash_algorithms(),
        auth_methods: auth_methods(),
        pkce_code_challenge_methods: pkce_code_challenge_methods(),
        jwk_use: jwk_use(),
        jwk_key_types: jwk_key_types(),
        ldap_vendors: ldap_vendors(),
        ldap_search_scopes: ldap_search_scopes(),
        edit_modes: edit_modes(),
        required_actions: required_actions(),
        otp_algorithms: otp_algorithms(),
        broker_sync_modes: broker_sync_modes(),
        broker_client_auth_methods: broker_client_auth_methods(),
        idp_mapper_types: idp_mapper_types(),
        mapper_types: mapper_types(),
        identity_provider_presets: issuerd_core::identity_provider_presets(),
        locales: locales(&state.available_locales),
        themes: themes(&state.available_themes),
        subject_types: subject_types(),
        client_installations: crate::client_installation::providers(),
    }
}

// ---------------------------------------------------------------------------
// Handlers
// ---------------------------------------------------------------------------

/// Get server metadata and available enum values.
///
/// Returns a comprehensive list of constants, enum values, and supported
/// configuration options used by the admin console dropdowns and forms.
/// Server-global and realm-agnostic: readable by any authenticated admin
/// token (master or realm-bound) carrying `view-realm`/`manage-realm`.
#[utoipa::path(
    get,
    path = "/admin/serverinfo",
    responses(
        (status = 200, description = "Server metadata", body = ServerInfoRepresentation),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
    ),
    tag = "Server Info"
)]
pub async fn get_serverinfo(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
) -> Result<Json<ServerInfoRepresentation>, AdminApiError> {
    require_roles(&auth, &["view-realm", "manage-realm"])?;
    Ok(Json(build_server_info(&state).await))
}

macro_rules! enum_endpoint {
    ($name:ident, $path:expr, $builder:ident, $tag:expr) => {
        #[utoipa::path(
            get,
            path = $path,
            responses(
                (status = 200, description = "List of enum values", body = Vec<EnumValueRepresentation>),
                (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
                (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
            ),
            tag = $tag
        )]
        pub async fn $name(
            Extension(auth): Extension<AdminAuth>,
        ) -> Result<Json<Vec<EnumValueRepresentation>>, AdminApiError> {
            require_roles(&auth, &["view-realm", "manage-realm"])?;
            Ok(Json($builder()))
        }
    };
}

macro_rules! spiffe_capability_enum_endpoint {
    ($name:ident, $path:expr, $builder:ident) => {
        #[utoipa::path(
            get,
            path = $path,
            responses(
                (status = 200, description = "List of enum values", body = Vec<EnumValueRepresentation>),
                (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
                (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
            ),
            tag = "Enums"
        )]
        pub async fn $name(
            State(state): State<Arc<AdminApiState>>,
            Extension(auth): Extension<AdminAuth>,
        ) -> Result<Json<Vec<EnumValueRepresentation>>, AdminApiError> {
            require_roles(&auth, &["view-realm", "manage-realm"])?;
            Ok(Json($builder(state.spiffe_enabled)))
        }
    };
}

enum_endpoint!(list_protocols, "/admin/enums/protocols", protocols, "Enums");
enum_endpoint!(list_ssl_required, "/admin/enums/ssl-required", ssl_required, "Enums");
enum_endpoint!(list_event_types, "/admin/enums/event-types", event_types, "Enums");
enum_endpoint!(list_event_listeners, "/admin/enums/event-listeners", event_listeners, "Enums");
enum_endpoint!(
    list_credential_types,
    "/admin/enums/credential-types",
    credential_types,
    "Enums"
);
enum_endpoint!(list_algorithms, "/admin/enums/algorithms", algorithms, "Enums");
enum_endpoint!(list_grant_types, "/admin/enums/grant-types", grant_types, "Enums");
enum_endpoint!(list_response_types, "/admin/enums/response-types", response_types, "Enums");
enum_endpoint!(list_response_modes, "/admin/enums/response-modes", response_modes, "Enums");
enum_endpoint!(list_requirements, "/admin/enums/requirements", requirements, "Enums");
spiffe_capability_enum_endpoint!(list_provider_ids, "/admin/enums/provider-ids", provider_ids);
spiffe_capability_enum_endpoint!(
    list_client_authenticator_types,
    "/admin/enums/client-authenticator-types",
    client_authenticator_types
);
enum_endpoint!(list_operation_types, "/admin/enums/operation-types", operation_types, "Enums");
enum_endpoint!(list_prompts, "/admin/enums/prompts", prompts, "Enums");
enum_endpoint!(list_resource_types, "/admin/enums/resource-types", resource_types, "Enums");
enum_endpoint!(list_hash_algorithms, "/admin/enums/hash-algorithms", hash_algorithms, "Enums");
enum_endpoint!(list_auth_methods, "/admin/enums/auth-methods", auth_methods, "Enums");
enum_endpoint!(
    list_pkce_code_challenge_methods,
    "/admin/enums/pkce-code-challenge-methods",
    pkce_code_challenge_methods,
    "Enums"
);
enum_endpoint!(list_jwk_use, "/admin/enums/jwk-use", jwk_use, "Enums");
enum_endpoint!(list_jwk_key_types, "/admin/enums/jwk-key-types", jwk_key_types, "Enums");
enum_endpoint!(list_ldap_vendors, "/admin/enums/ldap-vendors", ldap_vendors, "Enums");
enum_endpoint!(
    list_ldap_search_scopes,
    "/admin/enums/ldap-search-scopes",
    ldap_search_scopes,
    "Enums"
);
enum_endpoint!(list_edit_modes, "/admin/enums/edit-modes", edit_modes, "Enums");
enum_endpoint!(
    list_required_actions,
    "/admin/enums/required-actions",
    required_actions,
    "Enums"
);
enum_endpoint!(list_otp_algorithms, "/admin/enums/otp-algorithms", otp_algorithms, "Enums");
enum_endpoint!(
    list_broker_sync_modes,
    "/admin/enums/broker-sync-modes",
    broker_sync_modes,
    "Enums"
);
enum_endpoint!(
    list_broker_client_auth_methods,
    "/admin/enums/broker-client-auth-methods",
    broker_client_auth_methods,
    "Enums"
);
enum_endpoint!(
    list_idp_mapper_types,
    "/admin/enums/idp-mapper-types",
    idp_mapper_types,
    "Enums"
);
enum_endpoint!(list_mapper_types, "/admin/enums/mapper-types", mapper_types, "Enums");
enum_endpoint!(list_subject_types, "/admin/enums/subject-types", subject_types, "Enums");

// Locales are state-backed (the boot-time themes-directory scan can contribute
// theme-supplied locales), so the handler is written out like `list_themes`
// instead of using `enum_endpoint!`. NOTE: no doc comment here on purpose —
// utoipa lifts `///` lines into the spec's `summary`, and the committed
// OpenAPI spec documents this endpoint without one.
#[utoipa::path(
    get,
    path = "/admin/enums/locales",
    responses(
        (status = 200, description = "List of enum values", body = Vec<EnumValueRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
    ),
    tag = "Enums"
)]
pub async fn list_locales(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
) -> Result<Json<Vec<EnumValueRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-realm", "manage-realm"])?;
    Ok(Json(locales(&state.available_locales)))
}

/// List registered authenticator providers (flow execution provider ids).
#[utoipa::path(
    get,
    path = "/admin/enums/authenticators",
    responses(
        (status = 200, description = "List of enum values", body = Vec<EnumValueRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
    ),
    tag = "Enums"
)]
pub async fn list_authenticators(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
) -> Result<Json<Vec<EnumValueRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-realm", "manage-realm"])?;
    Ok(Json(authenticators(&state).await))
}

/// List available login themes (built-in plus themes directory scan).
#[utoipa::path(
    get,
    path = "/admin/enums/themes",
    responses(
        (status = 200, description = "List of enum values", body = Vec<EnumValueRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
    ),
    tag = "Enums"
)]
pub async fn list_themes(
    State(state): State<Arc<AdminApiState>>,
    Extension(auth): Extension<AdminAuth>,
) -> Result<Json<Vec<EnumValueRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-realm", "manage-realm"])?;
    Ok(Json(themes(&state.available_themes)))
}

/// List client installation providers (formats accepted by the client
/// installation endpoint for the "Download adapter config" dialog).
#[utoipa::path(
    get,
    path = "/admin/enums/client-installations",
    responses(
        (status = 200, description = "List of client installation providers", body = Vec<crate::dto::ClientInstallationProviderRepresentation>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
    ),
    tag = "Enums"
)]
pub async fn list_client_installations(
    Extension(auth): Extension<AdminAuth>,
) -> Result<Json<Vec<crate::dto::ClientInstallationProviderRepresentation>>, AdminApiError> {
    require_roles(&auth, &["view-realm", "manage-realm"])?;
    Ok(Json(crate::client_installation::providers()))
}

/// List identity provider presets (config templates for well-known providers).
#[utoipa::path(
    get,
    path = "/admin/enums/identity-provider-presets",
    responses(
        (status = 200, description = "List of identity provider presets", body = Vec<issuerd_core::IdpPreset>),
        (status = 401, description = "Unauthorized", body = crate::error::AdminApiErrorResponse),
        (status = 403, description = "Forbidden", body = crate::error::AdminApiErrorResponse),
    ),
    tag = "Enums"
)]
pub async fn list_identity_provider_presets(
    Extension(auth): Extension<AdminAuth>,
) -> Result<Json<Vec<issuerd_core::IdpPreset>>, AdminApiError> {
    require_roles(&auth, &["view-realm", "manage-realm"])?;
    Ok(Json(issuerd_core::identity_provider_presets()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn server_info_contains_all_sections() {
        let state = crate::test_utils::tests::test_state(vec![]);
        let info = build_server_info(&state).await;
        assert!(!info.protocols.is_empty());
        assert!(!info.ssl_required.is_empty());
        assert!(!info.event_types.is_empty());
        assert!(!info.event_listeners.is_empty());
        assert!(!info.credential_types.is_empty());
        assert!(!info.algorithms.is_empty());
        assert!(!info.grant_types.is_empty());
        assert!(!info.response_types.is_empty());
        assert!(!info.response_modes.is_empty());
        assert!(!info.requirements.is_empty());
        assert!(!info.authenticators.is_empty());
        assert!(!info.provider_ids.is_empty());
        assert!(!info.client_authenticator_types.is_empty());
        assert!(!info.operation_types.is_empty());
        assert!(!info.prompts.is_empty());
        assert!(!info.resource_types.is_empty());
        assert!(!info.hash_algorithms.is_empty());
        assert!(!info.auth_methods.is_empty());
        assert!(!info.pkce_code_challenge_methods.is_empty());
        assert!(!info.jwk_use.is_empty());
        assert!(!info.jwk_key_types.is_empty());
        assert!(!info.ldap_vendors.is_empty());
        assert!(!info.ldap_search_scopes.is_empty());
        assert!(!info.edit_modes.is_empty());
        assert!(!info.required_actions.is_empty());
        assert!(!info.otp_algorithms.is_empty());
        assert!(!info.broker_sync_modes.is_empty());
        assert!(!info.broker_client_auth_methods.is_empty());
        assert!(!info.idp_mapper_types.is_empty());
        assert!(!info.mapper_types.is_empty());
        assert!(!info.identity_provider_presets.is_empty());
        assert!(!info.locales.is_empty());
        assert!(!info.themes.is_empty());
        assert!(!info.client_installations.is_empty());
    }

    #[test]
    fn client_installations_are_nonempty_with_metadata() {
        let list = crate::client_installation::providers();
        for provider in &list {
            assert!(!provider.display_type.is_empty());
            assert!(!provider.help_text.is_empty());
            assert!(!provider.filename.is_empty());

            let expected_media_type =
                if provider.id == crate::client_installation::DOTENV_PROVIDER_ID {
                    "text/plain"
                } else {
                    "application/json"
                };
            assert_eq!(provider.media_type, expected_media_type);
            assert!(!provider.download_only);
        }
    }

    #[test]
    fn event_listeners_ship_logging_with_description() {
        let list = event_listeners();
        assert_eq!(list.len(), 1);
        assert_eq!(list[0].id, "logging");
        assert!(list[0].description.as_ref().is_some_and(|d| !d.is_empty()));
    }

    #[test]
    fn locales_match_shipped_bundles_with_labels() {
        let tags: Vec<String> =
            issuerd_core::i18n::SHIPPED_LOCALES.iter().map(|s| s.to_string()).collect();
        let list = locales(&tags);
        let ids: Vec<&str> = list.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, issuerd_core::i18n::SHIPPED_LOCALES);
        let en = list.iter().find(|v| v.id == "en").unwrap();
        assert_eq!(en.name, "English");
        let de = list.iter().find(|v| v.id == "de").unwrap();
        assert_eq!(de.name, "German");
        let fr = list.iter().find(|v| v.id == "fr").unwrap();
        assert_eq!(fr.name, "French");
        let pt_br = list.iter().find(|v| v.id == "pt-BR").unwrap();
        assert_eq!(pt_br.name, "Portuguese (Brazil)");
        let zh = list.iter().find(|v| v.id == "zh").unwrap();
        assert_eq!(zh.name, "Chinese");
        for item in &list {
            assert!(item.description.as_ref().is_some_and(|d| !d.is_empty()));
        }
    }

    #[test]
    fn locales_fall_back_to_raw_tag_for_theme_supplied_locales() {
        let tags = vec!["en".to_string(), "ru".to_string()];
        let list = locales(&tags);
        assert_eq!(list.len(), 2);
        let ru = list.iter().find(|v| v.id == "ru").unwrap();
        // Unknown tag: the raw tag is the name, with a generic description
        // (the description is part of the API contract and must not be None).
        assert_eq!(ru.name, "ru");
        assert!(ru.description.as_ref().is_some_and(|d| !d.is_empty()));
        assert_ne!(
            ru.description, list[0].description,
            "theme-supplied locales are described differently from built-ins"
        );
    }

    #[test]
    fn themes_map_names_to_ids_and_labels() {
        let names = vec!["issuerd".to_string(), "acme".to_string()];
        let list = themes(&names);
        assert_eq!(list.len(), 2);
        for (item, name) in list.iter().zip(names.iter()) {
            assert_eq!(&item.id, name);
            assert_eq!(&item.name, name);
            assert!(item.description.as_ref().is_some_and(|d| !d.is_empty()));
        }
    }

    #[tokio::test]
    async fn authenticators_list_registered_ids_with_display_names() {
        let state = crate::test_utils::tests::test_state(vec![]);
        let list = authenticators(&state).await;
        let ids: Vec<&str> = list.iter().map(|v| v.id.as_str()).collect();
        for expected in ["auth-cookie", "auth-otp-form", "auth-registration"] {
            assert!(ids.contains(&expected), "authenticators missing {expected}");
        }
        // Sorted by id; the label comes from the authenticator's display name
        // (the stub registry echoes the id as its display name).
        let mut sorted = ids.clone();
        sorted.sort_unstable();
        assert_eq!(ids, sorted);
        let cookie = list.iter().find(|v| v.id == "auth-cookie").unwrap();
        assert_eq!(cookie.name, "auth-cookie");
        assert_eq!(cookie.description.as_deref(), Some("auth-cookie"));
    }

    #[tokio::test]
    async fn serverinfo_handler_includes_locales_and_themes() {
        let role = issuerd_core::RoleName::new("view-realm").unwrap();
        let state = crate::test_utils::tests::test_state(vec![role.clone()]);
        let token_service = crate::test_utils::tests::MockTokenService { roles: vec![role] };
        let validated =
            issuerd_core::TokenService::validate_access_token(&token_service, "tok").unwrap();
        let auth = AdminAuth {
            claims: validated.claims,
        };
        let Json(info) = get_serverinfo(State(state), Extension(auth)).await.unwrap();
        assert_eq!(info.version, env!("CARGO_PKG_VERSION"));
        let locale_ids: Vec<&str> = info.locales.iter().map(|v| v.id.as_str()).collect();
        assert!(locale_ids.contains(&"en") && locale_ids.contains(&"de"));
        let theme_ids: Vec<&str> = info.themes.iter().map(|v| v.id.as_str()).collect();
        assert!(theme_ids.contains(&"issuerd"));
    }

    #[tokio::test]
    async fn serverinfo_requires_view_or_manage_realm() {
        // The middleware admits realm-bound admin tokens for this realm-less
        // read, so the view-realm/manage-realm guard stays the handler's job.
        let state = crate::test_utils::tests::test_state(vec![
            issuerd_core::RoleName::new("view-realm").unwrap(),
            issuerd_core::RoleName::new("manage-realm").unwrap(),
        ]);
        let Json(info) =
            get_serverinfo(State(state.clone()), Extension(auth_with_role("view-realm")))
                .await
                .unwrap();
        assert!(!info.protocols.is_empty());
        let Json(info) =
            get_serverinfo(State(state.clone()), Extension(auth_with_role("manage-realm")))
                .await
                .unwrap();
        assert!(!info.response_types.is_empty());
        let result =
            get_serverinfo(State(state), Extension(auth_with_role("manage-clients"))).await;
        assert!(matches!(result, Err(AdminApiError::Forbidden)));
    }

    #[test]
    fn provider_ids_include_broker_providers() {
        let list = provider_ids(false);
        let ids: Vec<&str> = list.iter().map(|v| v.id.as_str()).collect();
        for expected in ["oidc", "google", "microsoft", "github", "facebook"] {
            assert!(ids.contains(&expected), "provider_ids missing {expected}");
        }
    }

    #[tokio::test]
    async fn spiffe_enums_follow_the_node_capability() {
        let mut state = crate::test_utils::tests::test_state(vec![]);
        let auth = auth_with_role("view-realm");
        for enabled in [false, true] {
            Arc::get_mut(&mut state).unwrap().spiffe_enabled = enabled;
            let Json(providers) =
                list_provider_ids(State(state.clone()), Extension(auth.clone())).await.unwrap();
            let Json(authenticators) =
                list_client_authenticator_types(State(state.clone()), Extension(auth.clone()))
                    .await
                    .unwrap();
            let info = build_server_info(&state).await;
            for values in [&providers, &info.provider_ids] {
                assert_eq!(values.iter().any(|value| value.id == "spiffe"), enabled);
            }
            for values in [&authenticators, &info.client_authenticator_types] {
                assert_eq!(values.iter().any(|value| value.id == "federated-jwt"), enabled);
            }
            for legacy in ["ldap", "oidc", "github"] {
                assert!(providers.iter().any(|value| value.id == legacy));
            }
            for legacy in [
                "client-secret",
                "client-jwt",
                "client-secret-jwt",
                "client-x509",
            ] {
                assert!(authenticators.iter().any(|value| value.id == legacy));
            }
            if enabled {
                let provider = providers.iter().find(|value| value.id == "spiffe").unwrap();
                let authenticator =
                    authenticators.iter().find(|value| value.id == "federated-jwt").unwrap();
                assert_eq!(authenticator.name, "Signed JWT — Federated (SPIFFE preview)");
                for value in [provider, authenticator] {
                    assert!(value.description.as_ref().is_some_and(|text| !text.is_empty()));
                }
            }
        }
    }

    #[test]
    fn identity_provider_presets_have_provider_ids_and_descriptions() {
        let list = provider_ids(false);
        let known: Vec<&str> = list.iter().map(|v| v.id.as_str()).collect();
        for preset in issuerd_core::identity_provider_presets() {
            assert!(
                known.contains(&preset.provider_id.as_str()),
                "preset {} has no matching provider_ids entry",
                preset.provider_id
            );
            assert!(!preset.display_name.is_empty());
        }
    }

    #[test]
    fn enum_lists_have_ids_and_names() {
        for list in [
            protocols(),
            ssl_required(),
            event_types(),
            event_listeners(),
            credential_types(),
            algorithms(),
            grant_types(),
            response_types(),
            response_modes(),
            requirements(),
            provider_ids(false),
            client_authenticator_types(false),
            token_endpoint_auth_methods(false),
            operation_types(),
            prompts(),
            resource_types(),
            hash_algorithms(),
            auth_methods(),
            pkce_code_challenge_methods(),
            jwk_use(),
            jwk_key_types(),
            ldap_vendors(),
            ldap_search_scopes(),
            edit_modes(),
            required_actions(),
            otp_algorithms(),
            broker_sync_modes(),
            broker_client_auth_methods(),
            idp_mapper_types(),
            mapper_types(),
        ] {
            for item in &list {
                assert!(!item.id.is_empty(), "enum id must not be empty");
                assert!(!item.name.is_empty(), "enum name must not be empty");
            }
        }
    }

    #[test]
    fn required_actions_match_auth_flow_ids() {
        let actions = required_actions();
        let expected = [
            "VERIFY_EMAIL",
            "UPDATE_PASSWORD",
            "UPDATE_PROFILE",
            "CONFIGURE_TOTP",
            "TERMS_AND_CONDITIONS",
        ];
        assert_eq!(actions.len(), expected.len());
        for (action, exp) in actions.iter().zip(expected.iter()) {
            assert_eq!(action.id, *exp);
            // Descriptions are part of the API contract and must be surfaced
            // in the UI — never drop them.
            assert!(action.description.as_ref().is_some_and(|d| !d.is_empty()));
        }
    }

    #[test]
    fn otp_algorithms_match_core_wire_spellings() {
        let algs = otp_algorithms();
        let expected = ["HmacSHA1", "HmacSHA256", "HmacSHA512"];
        assert_eq!(algs.len(), expected.len());
        for (alg, exp) in algs.iter().zip(expected.iter()) {
            assert_eq!(alg.id, *exp);
            // The enum ids must parse back into the core algorithm type —
            // the realm DTO and the database column use the same spelling.
            assert!(alg.id.parse::<issuerd_core::OtpHashAlgorithm>().is_ok());
            assert!(alg.description.as_ref().is_some_and(|d| !d.is_empty()));
        }
    }

    #[test]
    fn algorithms_match_core_variants() {
        let algs = algorithms();
        let expected = vec![
            "RS256", "RS384", "RS512", "ES256", "ES384", "ES512", "HS256", "HS384", "HS512",
            "EdDSA",
        ];
        assert_eq!(algs.len(), expected.len());
        for (alg, exp) in algs.iter().zip(expected.iter()) {
            assert_eq!(alg.id, *exp);
        }
    }

    #[test]
    fn hmac_algorithms_are_marked_not_applicable_to_realm_signing() {
        // The SPA renders these descriptions next to the realm signing
        // algorithm and rotation dropdowns: symmetric HS* values parse as
        // valid `Algorithm`s but are ignored for realm token signing (and
        // rejected by rotation), and that contract must be visible to the
        // admin instead of silently ignored.
        for alg in algorithms() {
            let desc = alg.description.as_deref().unwrap_or_default();
            if alg.id.starts_with("HS") {
                assert!(
                    desc.contains("not applicable to realm token signing"),
                    "HS* description must disclose the realm-signing exclusion: {alg:?}"
                );
            } else {
                assert!(
                    !desc.contains("not applicable to realm token signing"),
                    "asymmetric algorithms stay applicable: {alg:?}"
                );
            }
        }
    }

    #[test]
    fn mapper_types_roundtrip_core_wire_spellings() {
        let list = mapper_types();
        assert_eq!(list.len(), issuerd_core::MapperType::ALL.len());
        for item in &list {
            // The enum id is the serde wire spelling and must parse back.
            let parsed: issuerd_core::MapperType =
                serde_json::from_str(&format!("\"{}\"", item.id)).unwrap();
            assert!(issuerd_core::MapperType::ALL.contains(&parsed));
            assert!(item.description.as_ref().is_some_and(|d| !d.is_empty()));
        }
    }

    fn auth_with_role(role: &str) -> AdminAuth {
        let role = issuerd_core::RoleName::new(role).unwrap();
        let token_service = crate::test_utils::tests::MockTokenService { roles: vec![role] };
        let validated =
            issuerd_core::TokenService::validate_access_token(&token_service, "tok").unwrap();
        AdminAuth {
            claims: validated.claims,
        }
    }

    type EnumListFuture = std::pin::Pin<
        Box<
            dyn std::future::Future<
                Output = Result<Json<Vec<EnumValueRepresentation>>, AdminApiError>,
            >,
        >,
    >;
    type EnumListHandler = fn(Extension<AdminAuth>) -> EnumListFuture;

    fn assert_enum_list(endpoint: &str, list: &[EnumValueRepresentation], expected_ids: &[&str]) {
        assert!(!list.is_empty(), "{endpoint} returned an empty list");
        let ids: Vec<&str> = list.iter().map(|v| v.id.as_str()).collect();
        for want in expected_ids {
            assert!(ids.contains(want), "{endpoint} is missing {want}");
        }
        for item in list {
            assert!(!item.name.is_empty(), "{endpoint}: {} has an empty name", item.id);
            // Descriptions are part of the API contract: the SPA surfaces
            // them in dropdowns and tooltips, so they must never be dropped.
            assert!(
                item.description.as_ref().is_some_and(|d| !d.is_empty()),
                "{endpoint}: {} must carry a description",
                item.id
            );
        }
    }

    #[tokio::test]
    async fn enum_endpoints_return_known_ids_with_descriptions() {
        let auth = auth_with_role("view-realm");
        let cases: &[(&str, EnumListHandler, &[&str])] = &[
            (
                "/admin/enums/protocols",
                |a| Box::pin(list_protocols(a)),
                &["openid-connect", "saml"],
            ),
            (
                "/admin/enums/ssl-required",
                |a| Box::pin(list_ssl_required(a)),
                &["none", "external", "all"],
            ),
            (
                "/admin/enums/event-types",
                |a| Box::pin(list_event_types(a)),
                &["login", "login_error", "ciba_approve", "invalid_signature"],
            ),
            (
                "/admin/enums/event-listeners",
                |a| Box::pin(list_event_listeners(a)),
                &["logging"],
            ),
            (
                "/admin/enums/credential-types",
                |a| Box::pin(list_credential_types(a)),
                &[
                    "password",
                    "totp",
                    "web_authn_passwordless",
                    "ssh_public_key",
                ],
            ),
            (
                "/admin/enums/algorithms",
                |a| Box::pin(list_algorithms(a)),
                &["RS256", "ES512", "EdDSA"],
            ),
            (
                "/admin/enums/grant-types",
                |a| Box::pin(list_grant_types(a)),
                &[
                    "authorization_code",
                    "client_credentials",
                    "urn:ietf:params:oauth:grant-type:token-exchange",
                    "urn:openid:params:grant-type:ciba",
                ],
            ),
            (
                "/admin/enums/response-types",
                |a| Box::pin(list_response_types(a)),
                &["code", "id_token", "code id_token token"],
            ),
            (
                "/admin/enums/response-modes",
                |a| Box::pin(list_response_modes(a)),
                &["query", "form_post", "form_post.jwt"],
            ),
            (
                "/admin/enums/requirements",
                |a| Box::pin(list_requirements(a)),
                &["required", "conditional"],
            ),
            (
                "/admin/enums/operation-types",
                |a| Box::pin(list_operation_types(a)),
                &["CREATE", "ACTION"],
            ),
            (
                "/admin/enums/prompts",
                |a| Box::pin(list_prompts(a)),
                &["none", "select_account"],
            ),
            (
                "/admin/enums/resource-types",
                |a| Box::pin(list_resource_types(a)),
                &["REALM", "CLIENT_SCOPE", "INITIAL_ACCESS_TOKEN"],
            ),
            (
                "/admin/enums/hash-algorithms",
                |a| Box::pin(list_hash_algorithms(a)),
                &["argon2id", "pbkdf2"],
            ),
            (
                "/admin/enums/auth-methods",
                |a| Box::pin(list_auth_methods(a)),
                &["password", "spnego", "ciba"],
            ),
            (
                "/admin/enums/pkce-code-challenge-methods",
                |a| Box::pin(list_pkce_code_challenge_methods(a)),
                // S256-only: plain is rejected at authorize/token and not advertised.
                &["S256"],
            ),
            ("/admin/enums/jwk-use", |a| Box::pin(list_jwk_use(a)), &["sig", "enc"]),
            (
                "/admin/enums/jwk-key-types",
                |a| Box::pin(list_jwk_key_types(a)),
                &["RSA", "EC", "oct", "OKP"],
            ),
            (
                "/admin/enums/ldap-vendors",
                |a| Box::pin(list_ldap_vendors(a)),
                &["GENERIC", "ACTIVE_DIRECTORY", "SAMBA"],
            ),
            (
                "/admin/enums/ldap-search-scopes",
                |a| Box::pin(list_ldap_search_scopes(a)),
                &["SUBTREE", "ONELEVEL", "BASE"],
            ),
            (
                "/admin/enums/edit-modes",
                |a| Box::pin(list_edit_modes(a)),
                &["READONLY", "WRITABLE", "UNSYNCED"],
            ),
            (
                "/admin/enums/required-actions",
                |a| Box::pin(list_required_actions(a)),
                &["VERIFY_EMAIL", "TERMS_AND_CONDITIONS"],
            ),
            (
                "/admin/enums/otp-algorithms",
                |a| Box::pin(list_otp_algorithms(a)),
                &["HmacSHA1", "HmacSHA512"],
            ),
            (
                "/admin/enums/broker-sync-modes",
                |a| Box::pin(list_broker_sync_modes(a)),
                &["import", "force"],
            ),
            (
                "/admin/enums/broker-client-auth-methods",
                |a| Box::pin(list_broker_client_auth_methods(a)),
                &["client_secret_basic", "client_secret_post"],
            ),
            (
                "/admin/enums/idp-mapper-types",
                |a| Box::pin(list_idp_mapper_types(a)),
                &["attribute", "role", "username_template"],
            ),
            (
                "/admin/enums/mapper-types",
                |a| Box::pin(list_mapper_types(a)),
                &[
                    "oidc-usermodel-attribute-mapper",
                    "oidc-group-membership-mapper",
                    "oidc-allowed-origins-mapper",
                ],
            ),
            (
                "/admin/enums/subject-types",
                |a| Box::pin(list_subject_types(a)),
                &["public", "pairwise"],
            ),
        ];
        for (endpoint, handler, expected) in cases {
            let Json(list) = handler(Extension(auth.clone()))
                .await
                .unwrap_or_else(|e| panic!("{endpoint} failed: {e:?}"));
            assert_enum_list(endpoint, &list, expected);
        }
    }

    #[tokio::test]
    async fn state_backed_enum_endpoints_return_known_ids() {
        let state =
            crate::test_utils::tests::test_state(vec![
                issuerd_core::RoleName::new("view-realm").unwrap()
            ]);
        let auth = auth_with_role("view-realm");

        let Json(list) = list_themes(State(state.clone()), Extension(auth.clone())).await.unwrap();
        // test_state exposes the built-in `issuerd` theme.
        assert_enum_list("/admin/enums/themes", &list, &["issuerd"]);

        let Json(list) = list_locales(State(state.clone()), Extension(auth.clone())).await.unwrap();
        // Default test state exposes exactly the shipped built-in locales.
        assert_enum_list("/admin/enums/locales", &list, &["en", "de", "fr", "pt-BR", "zh"]);

        let Json(list) = list_authenticators(State(state), Extension(auth)).await.unwrap();
        // Ids come from the state's plugin registry; the stub mirrors the
        // issuerd-auth-flow built-ins.
        assert_enum_list(
            "/admin/enums/authenticators",
            &list,
            &[
                "auth-cookie",
                "auth-username-password",
                "auth-otp-form",
                "auth-webauthn",
                "auth-registration",
            ],
        );
    }

    #[tokio::test]
    async fn theme_supplied_locales_appear_in_serverinfo_and_enum_endpoint() {
        // A state whose boot-time theme scan found a `messages_es.json`
        // bundle: both surfaces must expose the extra locale.
        let state = crate::test_utils::tests::test_state_with_locales(
            vec![issuerd_core::RoleName::new("view-realm").unwrap()],
            vec!["en".to_string(), "de".to_string(), "es".to_string()],
        );
        let auth = auth_with_role("view-realm");

        let Json(info) =
            get_serverinfo(State(state.clone()), Extension(auth.clone())).await.unwrap();
        let ids: Vec<&str> = info.locales.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, ["en", "de", "es"]);
        let es = info.locales.iter().find(|v| v.id == "es").unwrap();
        assert_eq!(es.name, "es", "unknown tags fall back to the raw tag as name");
        assert!(es.description.as_ref().is_some_and(|d| !d.is_empty()));

        let Json(list) = list_locales(State(state), Extension(auth)).await.unwrap();
        let ids: Vec<&str> = list.iter().map(|v| v.id.as_str()).collect();
        assert_eq!(ids, ["en", "de", "es"]);
    }

    #[tokio::test]
    async fn client_installations_and_presets_endpoints_return_known_ids() {
        let auth = auth_with_role("view-realm");

        let Json(list) = list_client_installations(Extension(auth.clone())).await.unwrap();
        let ids: Vec<&str> = list.iter().map(|p| p.id.as_str()).collect();
        assert!(ids.contains(&"keycloak-oidc-keycloak-json"));
        assert!(ids.contains(&"generic-oidc-json"));
        for provider in &list {
            assert!(!provider.display_type.is_empty());
            assert!(!provider.help_text.is_empty());
        }

        let Json(list) = list_identity_provider_presets(Extension(auth)).await.unwrap();
        let ids: Vec<&str> = list.iter().map(|p| p.provider_id.as_str()).collect();
        for expected in ["oidc", "google", "microsoft", "github", "facebook"] {
            assert!(ids.contains(&expected), "presets missing {expected}");
        }
    }

    #[tokio::test]
    async fn enum_endpoints_require_view_or_manage_realm() {
        // manage-realm passes the guard as well (either role is accepted).
        let Json(list) = list_protocols(Extension(auth_with_role("manage-realm"))).await.unwrap();
        assert!(!list.is_empty());

        // A token with no realm-view role is rejected.
        let result = list_protocols(Extension(auth_with_role("manage-clients"))).await;
        assert!(matches!(result, Err(AdminApiError::Forbidden)));
    }
}
