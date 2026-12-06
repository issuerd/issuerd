// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// issuerd-server crate root: module declarations for the HTTP server composition root.

#![forbid(unsafe_code)]

pub mod bootstrap;
pub mod broker;
pub mod challenges;
pub mod ciba_approval;
pub mod ciba_step_up;
pub mod claims;
pub mod claims_cache;
pub mod client_assertion;
pub mod client_metadata;
pub mod config;
pub mod discovery_cache;
pub mod dpop;
pub mod email;
pub mod event_listeners;
pub mod fapi;
pub mod groups;
pub mod i18n;
pub mod mcp_account;
pub mod mcp_service;
pub mod mcp_strict;
pub mod mcp_write;
pub mod middleware;
pub mod mtls;
pub mod mtls_pki;
pub mod openapi;
pub mod outbound_http;
pub mod provisioner;
pub mod qr;
pub mod routes;
pub mod session_cache;
pub mod spiffe;
pub mod spiffe_client;
pub mod spiffe_metrics;
pub mod spiffe_replay;
pub mod state;
pub mod tls;
pub mod typestate;
pub mod userinfo_cache;
pub mod webhooks;
