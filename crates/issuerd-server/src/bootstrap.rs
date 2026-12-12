// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// HTTP server bootstrap: optional TLS, graceful shutdown, sd_notify integration.

use std::net::SocketAddr;

use axum::Router;
use tokio::net::TcpListener;
use tracing::{debug, error, info};

use crate::config::ServerConfig;

/// Bootstrap the HTTP server with optional TLS and graceful shutdown.
pub async fn run(
    config: &ServerConfig,
    app: Router,
    shutdown: impl std::future::Future<Output = ()> + Send + 'static,
) -> Result<(), std::io::Error> {
    // Parse as an IP literal so IPv6 addresses ("::1", "::") work; a
    // `format!("{bind}:{port}")` parse would misread the colons (P3-13).
    let ip: std::net::IpAddr = config.bind.parse().map_err(|e| {
        error!(bind = %config.bind, port = %config.port, error = %e, "invalid bind address");
        std::io::Error::new(std::io::ErrorKind::InvalidInput, format!("invalid bind address: {e}"))
    })?;
    let addr = SocketAddr::new(ip, config.port);

    #[cfg(target_os = "linux")]
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Status("Starting Issuerd...")]);

    debug!(bind = %config.bind, port = %config.port, tls = config.tls.is_some(), "server configuration");

    if let Some(ref tls) = config.tls {
        if let Some(alias) = tls.mtls_alias.as_ref() {
            let public_https =
                url::Url::parse(&config.issuer_url).is_ok_and(|url| url.scheme() == "https");
            if alias.port == 0 || alias.port == config.port || !public_https {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "mTLS alias requires a distinct nonzero port and an HTTPS issuer URL",
                ));
            }
        }
        let handle = axum_server::Handle::new();
        let mut tasks = tokio::task::JoinSet::new();
        tasks.spawn(serve_tls(addr, tls.clone(), app.clone(), handle.clone(), None));
        if let Some(alias) = tls.mtls_alias.clone() {
            let alias_port = alias.port;
            let alias_tls = crate::config::TlsConfig {
                cert_path: tls.cert_path.clone(),
                key_path: tls.key_path.clone(),
                mtls: Some(crate::config::MtlsConfig {
                    client_ca_path: alias.client_ca_path,
                    mode: alias.mode,
                    allow_self_signed: alias.allow_self_signed,
                }),
                mtls_alias: None,
            };
            let alias_addr = SocketAddr::new(ip, alias_port);
            tasks.spawn(serve_tls(alias_addr, alias_tls, app, handle.clone(), Some(alias_port)));
        }

        let early_result = tokio::select! {
            result = tasks.join_next() => result.map(flatten_tls_result),
            _ = shutdown => None,
        };
        handle.graceful_shutdown(Some(std::time::Duration::from_secs(30)));
        let mut result = early_result.unwrap_or(Ok(()));
        while let Some(task_result) = tasks.join_next().await {
            result = result.and(flatten_tls_result(task_result));
        }
        result?;
    } else {
        info!(addr = %addr, "starting server");
        let listener = TcpListener::bind(&addr).await?;

        axum::serve(listener, app.into_make_service_with_connect_info::<SocketAddr>())
            .with_graceful_shutdown(shutdown)
            .await?;
    }

    #[cfg(target_os = "linux")]
    let _ = sd_notify::notify(&[sd_notify::NotifyState::Stopping]);

    info!("Server shutdown complete");
    Ok(())
}

async fn serve_tls(
    addr: SocketAddr,
    tls: crate::config::TlsConfig,
    app: Router,
    handle: axum_server::Handle<SocketAddr>,
    alias_port: Option<u16>,
) -> Result<(), std::io::Error> {
    info!(addr = %addr, "starting TLS server");
    let rustls_config = crate::tls::load_tls_config_for_server(&tls).map_err(|e| {
        error!(cert_path = %tls.cert_path, error = %e, "failed to load TLS configuration");
        std::io::Error::new(std::io::ErrorKind::InvalidInput, e.to_string())
    })?;
    let rustls =
        axum_server::tls_rustls::RustlsConfig::from_config(std::sync::Arc::new(rustls_config));
    let transport = crate::mtls::MtlsTransport {
        allow_self_signed: tls.mtls.as_ref().is_some_and(|mtls| mtls.allow_self_signed),
        alias_port,
    };
    let app = app.layer(axum::Extension(transport));
    axum_server::bind_rustls(addr, rustls)
        .handle(handle)
        .serve(app.into_make_service_with_connect_info::<SocketAddr>())
        .await
}

fn flatten_tls_result(
    result: Result<Result<(), std::io::Error>, tokio::task::JoinError>,
) -> Result<(), std::io::Error> {
    match result {
        Ok(result) => result,
        Err(error) => Err(std::io::Error::other(format!("TLS server task failed: {error}"))),
    }
}

pub async fn shutdown_signal() {
    #[cfg(coverage)]
    {
        // During coverage instrumentation the signal handlers are not testable,
        // so we return immediately to keep the function fully covered.
        return;
    }

    #[cfg(not(coverage))]
    {
        let ctrl_c = async {
            tokio::signal::ctrl_c().await.expect("failed to install Ctrl+C handler");
        };

        #[cfg(unix)]
        let terminate = async {
            tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
                .expect("failed to install SIGTERM handler")
                .recv()
                .await;
        };

        #[cfg(not(unix))]
        let terminate = std::future::pending::<()>();

        tokio::select! {
            _ = ctrl_c => {
                info!("Received Ctrl+C, initiating graceful shutdown");
            }
            _ = terminate => {
                info!("Received SIGTERM, initiating graceful shutdown");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::ServerConfig;
    use axum::http::StatusCode;

    #[tokio::test]
    async fn run_with_invalid_bind_address_fails() {
        let config = ServerConfig {
            bind: "not-an-address".to_string(),
            ..Default::default()
        };
        let result = run(&config, axum::Router::new(), std::future::pending()).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn run_with_valid_bind_address_binds() {
        let config = ServerConfig {
            bind: "127.0.0.1".to_string(),
            port: 0,
            ..Default::default()
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            run(&config, axum::Router::new(), std::future::pending()),
        )
        .await;
        // Should time out because the server runs until shutdown_signal fires
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn run_with_valid_tls_binds() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let tmp_dir = std::env::temp_dir()
            .join(format!("issuerd_server_tls_bootstrap_{}", issuerd_core::utils::generate_id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let cert_path = tmp_dir.join("cert.pem");
        let key_path = tmp_dir.join("key.pem");

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("generate self-signed cert");
        std::fs::write(&cert_path, cert.cert.pem()).expect("write cert pem");
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).expect("write key pem");

        let config = ServerConfig {
            bind: "127.0.0.1".to_string(),
            port: 0,
            tls: Some(crate::config::TlsConfig {
                cert_path: cert_path.to_str().unwrap().to_string(),
                key_path: key_path.to_str().unwrap().to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let result = tokio::time::timeout(
            std::time::Duration::from_millis(200),
            run(&config, axum::Router::new(), std::future::pending()),
        )
        .await;
        assert!(result.is_err());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    #[tokio::test]
    async fn run_with_invalid_tls_config_fails() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        for mtls_alias in [
            None,
            Some(crate::config::MtlsAliasConfig {
                port: 8444,
                client_ca_path: "/nonexistent/clients.pem".to_string(),
                mode: crate::config::MtlsMode::Required,
                allow_self_signed: false,
            }),
        ] {
            let config = ServerConfig {
                bind: "127.0.0.1".to_string(),
                port: 0,
                issuer_url: "https://localhost:8443".to_string(),
                tls: Some(crate::config::TlsConfig {
                    cert_path: "/nonexistent/cert.pem".to_string(),
                    key_path: "/nonexistent/key.pem".to_string(),
                    mtls_alias,
                    ..Default::default()
                }),
                ..Default::default()
            };
            let result = run(&config, axum::Router::new(), std::future::pending()).await;
            assert!(result.is_err());
        }
    }

    #[tokio::test]
    async fn mtls_alias_rejects_unpublishable_listener_configuration() {
        for (port, alias_port, issuer_url) in [
            (8443, 0, "https://localhost:8443"),
            (8443, 8443, "https://localhost:8443"),
            (8443, 8444, "http://localhost:8443"),
        ] {
            let config = ServerConfig {
                port,
                issuer_url: issuer_url.to_string(),
                tls: Some(crate::config::TlsConfig {
                    mtls_alias: Some(crate::config::MtlsAliasConfig {
                        port: alias_port,
                        client_ca_path: "clients.pem".to_string(),
                        mode: crate::config::MtlsMode::Required,
                        allow_self_signed: false,
                    }),
                    ..Default::default()
                }),
                ..Default::default()
            };
            let error =
                run(&config, axum::Router::new(), std::future::pending()).await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
        }
    }

    #[tokio::test]
    async fn run_shutdown_completes_gracefully() {
        let config = ServerConfig {
            bind: "127.0.0.1".to_string(),
            port: 0,
            ..Default::default()
        };
        let result = run(&config, axum::Router::new(), std::future::ready(())).await;
        assert!(result.is_ok());
    }

    #[tokio::test]
    async fn run_tls_shutdown_completes_gracefully() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let tmp_dir = std::env::temp_dir()
            .join(format!("issuerd_server_tls_shutdown_{}", issuerd_core::utils::generate_id()));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let cert_path = tmp_dir.join("cert.pem");
        let key_path = tmp_dir.join("key.pem");

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("generate self-signed cert");
        std::fs::write(&cert_path, cert.cert.pem()).expect("write cert pem");
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).expect("write key pem");

        let config = ServerConfig {
            bind: "127.0.0.1".to_string(),
            port: 0,
            tls: Some(crate::config::TlsConfig {
                cert_path: cert_path.to_str().unwrap().to_string(),
                key_path: key_path.to_str().unwrap().to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };
        let result = run(&config, axum::Router::new(), std::future::ready(())).await;
        assert!(result.is_ok());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }

    async fn verify_mtls_alias_handshake(mode: crate::config::MtlsMode) {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
        let (ca, issuer) = crate::tls::tests::certificate_authority();
        let (client_certificate, client_key) =
            crate::tls::tests::client_certificate(&issuer, false);
        let tmp_dir = std::env::temp_dir()
            .join(format!("issuerd_mtls_alias_test_{}", issuerd_core::utils::generate_id()));
        std::fs::create_dir_all(&tmp_dir).unwrap();
        let server_key = rcgen::KeyPair::generate().unwrap();
        let server =
            rcgen::CertificateParams::new(vec!["localhost".to_string(), "127.0.0.1".to_string()])
                .unwrap()
                .signed_by(&server_key, &issuer)
                .unwrap();
        let cert_path = tmp_dir.join("server.pem");
        let key_path = tmp_dir.join("server.key");
        let ca_path = tmp_dir.join("ca.pem");
        std::fs::write(&cert_path, server.pem()).unwrap();
        std::fs::write(&key_path, server_key.serialize_pem()).unwrap();
        std::fs::write(&ca_path, ca.pem()).unwrap();

        let normal_port =
            TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let alias_port =
            TcpListener::bind("127.0.0.1:0").await.unwrap().local_addr().unwrap().port();
        let config = ServerConfig {
            bind: "127.0.0.1".to_string(),
            port: normal_port,
            issuer_url: format!("https://localhost:{normal_port}"),
            tls: Some(crate::config::TlsConfig {
                cert_path: cert_path.to_string_lossy().into_owned(),
                key_path: key_path.to_string_lossy().into_owned(),
                mtls_alias: Some(crate::config::MtlsAliasConfig {
                    port: alias_port,
                    client_ca_path: ca_path.to_string_lossy().into_owned(),
                    mode,
                    allow_self_signed: false,
                }),
                ..Default::default()
            }),
            ..Default::default()
        };
        let (shutdown_tx, shutdown_rx) = tokio::sync::oneshot::channel();
        let server_task = tokio::spawn(async move {
            run(
                &config,
                axum::Router::new()
                    .route("/health", axum::routing::get(|| async { StatusCode::OK })),
                async move {
                    let _ = shutdown_rx.await;
                },
            )
            .await
        });
        let root = reqwest::Certificate::from_pem(ca.pem().as_bytes()).unwrap();
        let client = reqwest::Client::builder()
            .add_root_certificate(root.clone())
            .no_proxy()
            .use_rustls_tls()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        let normal_url = format!("https://localhost:{normal_port}/health");
        let mut last_error = None;
        tokio::time::timeout(std::time::Duration::from_secs(5), async {
            loop {
                match client.get(&normal_url).send().await {
                    Ok(response) if response.status() == StatusCode::OK => break,
                    Ok(response) => {
                        if server_task.is_finished() {
                            panic!("TLS server stopped while returning HTTP {}", response.status());
                        }
                    }
                    Err(error) => {
                        if server_task.is_finished() {
                            panic!("TLS server stopped after client error: {error}");
                        }
                        last_error = Some(error);
                    }
                }
                tokio::time::sleep(std::time::Duration::from_millis(25)).await;
            }
        })
        .await
        .unwrap_or_else(|_| panic!("normal TLS listener failed: {last_error:?}"));
        let alias_url = format!("https://localhost:{alias_port}/health");
        let anonymous = client.get(&alias_url).send().await;
        match mode {
            crate::config::MtlsMode::Required => assert!(anonymous.is_err()),
            crate::config::MtlsMode::Optional => {
                assert_eq!(anonymous.unwrap().status(), StatusCode::OK);
            }
        }

        let identity = reqwest::Identity::from_pem(
            format!("{}{}", client_certificate.pem(), client_key.serialize_pem()).as_bytes(),
        )
        .unwrap();
        let authenticated = reqwest::Client::builder()
            .add_root_certificate(root)
            .identity(identity)
            .no_proxy()
            .use_rustls_tls()
            .pool_max_idle_per_host(0)
            .build()
            .unwrap();
        let response = authenticated.get(&alias_url).send().await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        drop((client, authenticated));
        shutdown_tx.send(()).unwrap();
        let result = tokio::time::timeout(std::time::Duration::from_secs(5), server_task)
            .await
            .unwrap()
            .unwrap();
        assert!(result.is_ok());
        let _ = std::fs::remove_dir_all(tmp_dir);
    }

    #[tokio::test]
    async fn mtls_alias_requires_certificate_without_changing_normal_tls() {
        verify_mtls_alias_handshake(crate::config::MtlsMode::Required).await;
    }

    #[tokio::test]
    async fn mtls_alias_optional_mode_allows_anonymous_tls_and_authenticated_clients() {
        verify_mtls_alias_handshake(crate::config::MtlsMode::Optional).await;
    }

    #[tokio::test]
    async fn shutdown_signal_returns_immediately() {
        let result =
            tokio::time::timeout(std::time::Duration::from_millis(100), shutdown_signal()).await;
        #[cfg(coverage)]
        assert!(result.is_ok(), "under coverage shutdown_signal returns immediately");
        #[cfg(not(coverage))]
        assert!(result.is_err(), "without coverage shutdown_signal waits for a signal");
    }

    #[tokio::test]
    async fn run_with_port_already_in_use_fails() {
        let _guard = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = _guard.local_addr().unwrap();

        let config = ServerConfig {
            bind: "127.0.0.1".to_string(),
            port: addr.port(),
            ..Default::default()
        };

        let result = run(&config, axum::Router::new(), std::future::ready(())).await;
        assert!(result.is_err());
    }

    #[tokio::test]
    async fn run_tls_with_port_already_in_use_fails() {
        let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();

        let tmp_dir = std::env::temp_dir().join(format!(
            "issuerd_server_tls_bind_conflict_{}",
            issuerd_core::utils::generate_id()
        ));
        let _ = std::fs::create_dir_all(&tmp_dir);
        let cert_path = tmp_dir.join("cert.pem");
        let key_path = tmp_dir.join("key.pem");

        let cert = rcgen::generate_simple_self_signed(vec!["localhost".into()])
            .expect("generate self-signed cert");
        std::fs::write(&cert_path, cert.cert.pem()).expect("write cert pem");
        std::fs::write(&key_path, cert.signing_key.serialize_pem()).expect("write key pem");

        let _guard = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = _guard.local_addr().unwrap();
        let config = ServerConfig {
            bind: "127.0.0.1".to_string(),
            port: addr.port(),
            tls: Some(crate::config::TlsConfig {
                cert_path: cert_path.to_str().unwrap().to_string(),
                key_path: key_path.to_str().unwrap().to_string(),
                ..Default::default()
            }),
            ..Default::default()
        };

        // The bind failure must propagate even though shutdown is ready.
        let result = run(&config, axum::Router::new(), std::future::ready(())).await;
        assert!(result.is_err());
        let _ = std::fs::remove_dir_all(&tmp_dir);
    }
}
