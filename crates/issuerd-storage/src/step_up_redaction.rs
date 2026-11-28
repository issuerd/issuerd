// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>

use issuerd_core::{
    mcp_step_up_sensitive_key, Client, Credential, FlowConfig, Group, IdentityProviderConfig,
    Realm, Role, User,
};
use serde_json::Value;

pub(crate) fn redacted_user(mut value: User) -> User {
    value.attributes.retain(|key, _| !mcp_step_up_sensitive_key(key));
    value
}

pub(crate) fn redacted_client(mut value: Client) -> Client {
    value.secret = None;
    value.attributes.retain(|key, _| !mcp_step_up_sensitive_key(key));
    value
}

pub(crate) fn redacted_realm(mut value: Realm) -> Realm {
    value.attributes.retain(|key, _| !mcp_step_up_sensitive_key(key));
    value
}

pub(crate) fn redacted_group(mut value: Group) -> Group {
    value.attributes.retain(|key, _| !mcp_step_up_sensitive_key(key));
    value
}

pub(crate) fn redacted_role(mut value: Role) -> Role {
    value.attributes.retain(|key, _| !mcp_step_up_sensitive_key(key));
    value
}

pub(crate) fn redacted_idp(mut value: IdentityProviderConfig) -> IdentityProviderConfig {
    value.config.retain(|key, _| !mcp_step_up_sensitive_key(key));
    value
}

pub(crate) fn redacted_flow(mut value: FlowConfig) -> FlowConfig {
    for stage in &mut value.stages {
        if let Some(config) = &mut stage.authenticator_config {
            config.config.retain(|key, _| !mcp_step_up_sensitive_key(key));
        }
    }
    value
}

pub(crate) fn redacted_credential(mut value: Credential) -> Credential {
    value.secret_data.clear();
    value.credential_data = Value::Null;
    value
}

pub(crate) fn same_credentials(mut left: Vec<Credential>, mut right: Vec<Credential>) -> bool {
    left = left.into_iter().map(redacted_credential).collect();
    right = right.into_iter().map(redacted_credential).collect();
    left.sort_by(|a, b| a.id.cmp(&b.id));
    right.sort_by(|a, b| a.id.cmp(&b.id));
    left == right
}
