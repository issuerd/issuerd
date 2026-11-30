// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Dmitry Andreev. <da@issuerd.org>
//
// Redis-backed distributed cache supporting single-node and cluster modes.

use std::sync::Arc;
use std::time::Duration;

use async_trait::async_trait;
use futures::StreamExt;
use issuerd_core::{DistributedCache, IssuerdError};
use tracing::{error, info, instrument, warn};

/// Bounds on connection setup and in-flight commands. redis-rs applies no
/// default timeout, so without these a black-holed Redis address (or a dead
/// peer whose connection never errors) would stall `/ready` and every cache
/// caller indefinitely while the global connection mutex is held.
const CONNECTION_TIMEOUT: Duration = Duration::from_secs(5);
const RESPONSE_TIMEOUT: Duration = Duration::from_secs(5);

/// Connection configuration for single-node mode (initial connect and every
/// reconnect after a dropped connection).
fn connection_config() -> redis::AsyncConnectionConfig {
    redis::AsyncConnectionConfig::new()
        .set_connection_timeout(Some(CONNECTION_TIMEOUT))
        .set_response_timeout(Some(RESPONSE_TIMEOUT))
}

enum RedisConn {
    Single(redis::aio::MultiplexedConnection),
    Cluster(redis::cluster_async::ClusterConnection),
}

/// Strip credentials from a Redis URL for logs and error messages:
/// `redis://user:secret@host:6379/0` becomes `redis://***@host:6379/0`.
/// Best-effort string surgery; a value without recognizable userinfo is
/// returned unchanged.
fn sanitize_url(url: &str) -> String {
    let Some(scheme_end) = url.find("://") else {
        return url.to_string();
    };
    let rest = &url[scheme_end + 3..];
    let authority_end = rest.find('/').unwrap_or(rest.len());
    if let Some(at) = rest[..authority_end].rfind('@') {
        format!("{}://***@{}", &url[..scheme_end], &rest[at + 1..])
    } else {
        url.to_string()
    }
}

/// Render an upstream Redis error safe to log: client-creation parse errors
/// may embed the connection URL (including its password), so replace every
/// occurrence of the raw URL with its credential-stripped form.
fn sanitized_error(e: &redis::RedisError, urls: &[&str]) -> String {
    let mut text = e.to_string();
    for url in urls {
        text = text.replace(url, &sanitize_url(url));
    }
    text
}

/// True when a command failure means the connection itself is dead (Redis
/// server restart, TCP reset, broken pipe, unexpected EOF) and must be
/// replaced before the next command can succeed. Delegates to the redis
/// crate's own classification: `is_connection_dropped` covers the I/O error
/// shapes and `is_unrecoverable_error` covers the driver's "reconnect"
/// signal. Server-side errors (wrong type, script errors, redirects — those
/// are handled internally by the cluster connection) return `false` and are
/// surfaced to the caller unchanged.
fn reconnectable(e: &redis::RedisError) -> bool {
    e.is_connection_dropped() || e.is_unrecoverable_error()
}

/// Redis-backed distributed cache supporting single-node and cluster modes.
///
/// The cache owns a single connection (multiplexed for single-node, cluster
/// for cluster mode) and transparently replaces it when the server restarts
/// or the TCP connection is reset: an operation that fails with a
/// connection-level error triggers one reconnect and a single retry, so a
/// Redis restart no longer leaves every subsequent call failing until the
/// daemon restarts (see `reconnectable`). Pub/sub subscriptions are likewise
/// re-established after an interruption.
pub struct RedisCache {
    single_client: Option<redis::Client>,
    cluster_client: Option<redis::cluster::ClusterClient>,
    conn: tokio::sync::Mutex<RedisConn>,
}

impl RedisCache {
    #[instrument(skip_all)]
    pub async fn connect(redis_url: &str) -> Result<Self, IssuerdError> {
        info!("connecting to Redis");
        let client = redis::Client::open(redis_url).map_err(|e| {
            let e = sanitized_error(&e, &[redis_url]);
            error!(error = %e, "redis client creation failed");
            IssuerdError::ServerError(format!("redis client create failed: {e}"))
        })?;
        let conn = client
            .get_multiplexed_async_connection_with_config(&connection_config())
            .await
            .map_err(|e| {
                let e = sanitized_error(&e, &[redis_url]);
                error!(error = %e, "redis connection failed");
                IssuerdError::ServerError(format!("redis connection failed: {e}"))
            })?;
        Ok(Self {
            single_client: Some(client),
            cluster_client: None,
            conn: tokio::sync::Mutex::new(RedisConn::Single(conn)),
        })
    }

    #[instrument(skip_all)]
    pub async fn connect_cluster(nodes: &[String]) -> Result<Self, IssuerdError> {
        info!("connecting to Redis cluster");
        let client = redis::cluster::ClusterClient::builder(nodes.to_vec())
            .connection_timeout(CONNECTION_TIMEOUT)
            .response_timeout(RESPONSE_TIMEOUT)
            .build()
            .map_err(|e| {
                let urls: Vec<&str> = nodes.iter().map(String::as_str).collect();
                let e = sanitized_error(&e, &urls);
                error!(error = %e, "redis cluster client creation failed");
                IssuerdError::ServerError(format!("redis cluster client create failed: {e}"))
            })?;
        let conn = client.get_async_connection().await.map_err(|e| {
            let urls: Vec<&str> = nodes.iter().map(String::as_str).collect();
            let e = sanitized_error(&e, &urls);
            error!(error = %e, "redis cluster connection failed");
            IssuerdError::ServerError(format!("redis cluster connection failed: {e}"))
        })?;
        Ok(Self {
            single_client: None,
            cluster_client: Some(client),
            conn: tokio::sync::Mutex::new(RedisConn::Cluster(conn)),
        })
    }

    /// Re-establish the underlying connection, replacing the dead one. Called
    /// with the connection mutex held; if Redis is still unavailable the
    /// reconnect error is returned and the next operation will try again.
    #[instrument(skip_all)]
    async fn reconnect(&self, guard: &mut RedisConn) -> Result<(), IssuerdError> {
        match guard {
            RedisConn::Single(_) => {
                let client = self.single_client.as_ref().ok_or_else(|| {
                    IssuerdError::ServerError("redis reconnect failed: no client configured".into())
                })?;
                let conn = client
                    .get_multiplexed_async_connection_with_config(&connection_config())
                    .await
                    .map_err(|e| {
                        error!(error = %e, "redis reconnect failed");
                        IssuerdError::ServerError(format!("redis reconnect failed: {e}"))
                    })?;
                *guard = RedisConn::Single(conn);
                Ok(())
            }
            RedisConn::Cluster(_) => {
                let client = self.cluster_client.as_ref().ok_or_else(|| {
                    IssuerdError::ServerError(
                        "redis cluster reconnect failed: no client configured".into(),
                    )
                })?;
                let conn = client.get_async_connection().await.map_err(|e| {
                    error!(error = %e, "redis cluster reconnect failed");
                    IssuerdError::ServerError(format!("redis cluster reconnect failed: {e}"))
                })?;
                *guard = RedisConn::Cluster(conn);
                Ok(())
            }
        }
    }

    /// Execute `cmd`, replacing a dead connection and retrying once when the
    /// failure means the connection itself is gone. Server-side errors
    /// (wrong type, script errors, ...) are returned to the caller unchanged.
    async fn query<T>(&self, op: &str, cmd: &redis::Cmd) -> Result<T, IssuerdError>
    where
        T: redis::FromRedisValue,
    {
        let mut guard = self.conn.lock().await;
        let first = match &mut *guard {
            RedisConn::Single(conn) => cmd.query_async(conn).await,
            RedisConn::Cluster(conn) => cmd.query_async(conn).await,
        };
        match first {
            Ok(value) => Ok(value),
            Err(err) if reconnectable(&err) => {
                warn!(operation = %op, error = %err, "redis connection lost; reconnecting");
                self.reconnect(&mut guard).await?;
                match &mut *guard {
                    RedisConn::Single(conn) => cmd.query_async(conn).await,
                    RedisConn::Cluster(conn) => cmd.query_async(conn).await,
                }
                .map_err(|err| IssuerdError::ServerError(format!("redis {op} failed: {err}")))
            }
            Err(err) => Err(IssuerdError::ServerError(format!("redis {op} failed: {err}"))),
        }
    }

    /// Execute a prepared Lua `invocation`, replacing a dead connection and
    /// retrying once when the failure means the connection itself is gone.
    async fn invoke<T>(
        &self,
        op: &str,
        invocation: &redis::ScriptInvocation<'_>,
    ) -> Result<T, IssuerdError>
    where
        T: redis::FromRedisValue,
    {
        let mut guard = self.conn.lock().await;
        let first = match &mut *guard {
            RedisConn::Single(conn) => invocation.invoke_async(conn).await,
            RedisConn::Cluster(conn) => invocation.invoke_async(conn).await,
        };
        match first {
            Ok(value) => Ok(value),
            Err(err) if reconnectable(&err) => {
                warn!(operation = %op, error = %err, "redis connection lost; reconnecting");
                self.reconnect(&mut guard).await?;
                match &mut *guard {
                    RedisConn::Single(conn) => invocation.invoke_async(conn).await,
                    RedisConn::Cluster(conn) => invocation.invoke_async(conn).await,
                }
                .map_err(|err| IssuerdError::ServerError(format!("redis {op} failed: {err}")))
            }
            Err(err) => Err(IssuerdError::ServerError(format!("redis {op} failed: {err}"))),
        }
    }
}

#[async_trait]
impl DistributedCache for RedisCache {
    async fn get(&self, key: &str) -> Result<Option<Vec<u8>>, IssuerdError> {
        self.query("get", &redis::Cmd::get(key)).await
    }

    async fn set(
        &self,
        key: &str,
        value: Vec<u8>,
        ttl: Option<Duration>,
    ) -> Result<(), IssuerdError> {
        let mut cmd = redis::Cmd::set(key, value);
        if let Some(ttl) = ttl {
            cmd.arg("PX").arg(ttl.as_millis() as u64);
        }
        self.query("set", &cmd).await
    }

    async fn delete(&self, key: &str) -> Result<(), IssuerdError> {
        self.query("del", &redis::Cmd::del(key)).await
    }

    async fn get_and_delete(&self, key: &str) -> Result<Option<Vec<u8>>, IssuerdError> {
        self.query("getdel", redis::cmd("GETDEL").arg(key)).await
    }

    async fn compare_and_delete(&self, key: &str, expected: Vec<u8>) -> Result<bool, IssuerdError> {
        let script = redis::Script::new(
            r#"
            if redis.call('GET', KEYS[1]) == ARGV[1] then
                return redis.call('DEL', KEYS[1])
            end
            return 0
            "#,
        );
        let mut invocation = script.key(key);
        invocation.arg(&expected);
        let result: i64 = self.invoke("compare-delete", &invocation).await?;
        Ok(result == 1)
    }

    async fn create_if_absent(
        &self,
        key: &str,
        value: Vec<u8>,
        ttl: Option<std::time::Duration>,
    ) -> Result<bool, IssuerdError> {
        let script = redis::Script::new(
            r#"
            if ARGV[2] ~= '' then
                return redis.call('SET', KEYS[1], ARGV[1], 'NX', 'PX', ARGV[2])
            end
            return redis.call('SET', KEYS[1], ARGV[1], 'NX')
            "#,
        );
        let ttl = ttl.map(|duration| duration.as_millis().to_string()).unwrap_or_default();
        let mut invocation = script.key(key);
        invocation.arg(&value).arg(ttl);
        let result: Option<String> = self.invoke("create", &invocation).await?;
        Ok(result.is_some())
    }

    async fn claim_and_create(
        &self,
        claim_key: &str,
        expected: Vec<u8>,
        create_key: &str,
        create_value: Vec<u8>,
        create_ttl: Option<std::time::Duration>,
    ) -> Result<bool, IssuerdError> {
        let script = redis::Script::new(
            r#"
            if redis.call('GET', KEYS[1]) ~= ARGV[1] then
                return 0
            end
            redis.call('DEL', KEYS[1])
            if ARGV[3] ~= '' then
                redis.call('SET', KEYS[2], ARGV[2], 'PX', ARGV[3])
            else
                redis.call('SET', KEYS[2], ARGV[2])
            end
            return 1
            "#,
        );
        let ttl = create_ttl.map(|duration| duration.as_millis().to_string()).unwrap_or_default();
        let mut invocation = script.key(claim_key);
        invocation.key(create_key).arg(&expected).arg(&create_value).arg(ttl);
        let result: i64 = self.invoke("claim-create", &invocation).await?;
        Ok(result == 1)
    }

    async fn compare_and_swap(
        &self,
        key: &str,
        expected: Option<Vec<u8>>,
        new: Vec<u8>,
    ) -> Result<bool, IssuerdError> {
        let script = redis::Script::new(match expected {
            Some(_) => {
                r#"
                        if redis.call("get", KEYS[1]) == ARGV[1] then
                            redis.call("set", KEYS[1], ARGV[2], "KEEPTTL")
                            return 1
                        else
                            return 0
                        end
                        "#
            }
            None => {
                r#"
                        if redis.call("exists", KEYS[1]) == 0 then
                            redis.call("set", KEYS[1], ARGV[1])
                            return 1
                        else
                            return 0
                        end
                        "#
            }
        });
        let mut invocation = script.key(key);
        if let Some(expected_value) = &expected {
            invocation.arg(expected_value);
            invocation.arg(&new);
        } else {
            invocation.arg(&new);
        }
        let result: i64 = self.invoke("cas", &invocation).await?;
        Ok(result == 1)
    }

    async fn increment(&self, key: &str, ttl: Option<Duration>) -> Result<u64, IssuerdError> {
        // INCR is atomic server-side; PEXPIRE is applied only when the counter
        // is first created (v == 1), matching the trait contract. An empty
        // ARGV[1] means "no TTL".
        let ttl_millis = ttl.map(|t| (t.as_millis() as u64).to_string()).unwrap_or_default();
        let script = redis::Script::new(
            r#"
            local v = redis.call('INCR', KEYS[1])
            if v == 1 and ARGV[1] ~= '' then redis.call('PEXPIRE', KEYS[1], ARGV[1]) end
            return v
            "#,
        );
        let mut invocation = script.key(key);
        invocation.arg(&ttl_millis);
        self.invoke("increment", &invocation).await
    }

    async fn publish(&self, channel: &str, message: Vec<u8>) -> Result<(), IssuerdError> {
        self.query("publish", &redis::Cmd::publish(channel, message)).await
    }

    /// Uses `SCAN` with `MATCH <pattern>` and `COUNT 500`, iterating the
    /// cursor until it returns to 0. Unlike `KEYS`, `SCAN` is incremental
    /// and does not block the server.
    ///
    /// Under Redis Cluster the `SCAN` command is routed to a single node, so
    /// the result covers only that node's keyspace (best-effort for admin
    /// views); the shipped deployment is single-node.
    async fn scan_keys(&self, pattern: &str) -> Result<Vec<String>, IssuerdError> {
        let mut cursor = 0u64;
        let mut keys = Vec::new();
        loop {
            // SCAN replies with a (next-cursor, keys) tuple.
            let mut cmd = redis::cmd("SCAN");
            cmd.arg(cursor).arg("MATCH").arg(pattern).arg("COUNT").arg(500);
            let (next, batch): (u64, Vec<String>) = self.query("scan", &cmd).await?;
            keys.extend(batch);
            cursor = next;
            if cursor == 0 {
                return Ok(keys);
            }
        }
    }

    async fn subscribe(
        &self,
        channel: &str,
        handler: Box<dyn Fn(Vec<u8>) + Send + Sync>,
    ) -> Result<(), IssuerdError> {
        let Some(client) = &self.single_client else {
            return Err(IssuerdError::ServerError("cluster pub/sub not yet implemented".into()));
        };
        let handler: Arc<dyn Fn(Vec<u8>) + Send + Sync> = Arc::from(handler);
        let client = client.clone();
        let channel = channel.to_string();
        tokio::spawn(async move {
            // The pub/sub connection dies together with the Redis server
            // (restart, failover); re-establish the subscription instead of
            // silently stopping event delivery. Capped exponential backoff
            // keeps a down server from producing a WARN every second.
            let mut backoff = Duration::from_millis(250);
            loop {
                match pubsub_loop(&client, &channel, &handler).await {
                    Ok(()) => {
                        warn!(channel = %channel, "redis pub/sub stream ended; resubscribing")
                    }
                    Err(err) => {
                        warn!(channel = %channel, error = %err, "redis pub/sub interrupted; resubscribing")
                    }
                }
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(Duration::from_secs(5));
            }
        });
        Ok(())
    }
}

/// Run one pub/sub subscription until the stream ends or the connection
/// breaks; the caller loop resubscribes.
async fn pubsub_loop(
    client: &redis::Client,
    channel: &str,
    handler: &Arc<dyn Fn(Vec<u8>) + Send + Sync>,
) -> Result<(), IssuerdError> {
    let mut pubsub = client
        .get_async_pubsub()
        .await
        .map_err(|e| IssuerdError::ServerError(format!("redis pubsub create failed: {e}")))?;
    pubsub
        .subscribe(channel)
        .await
        .map_err(|e| IssuerdError::ServerError(format!("redis subscribe failed: {e}")))?;
    let mut stream = pubsub.into_on_message();
    while let Some(msg) = stream.next().await {
        let payload: Result<Vec<u8>, _> = msg.get_payload();
        if let Ok(payload) = payload {
            handler(payload);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;
    use std::time::Instant;
    use testcontainers::{core::WaitFor, runners::AsyncRunner, GenericImage};

    #[test]
    fn sanitize_url_strips_userinfo() {
        assert_eq!(
            sanitize_url("redis://user:secret@redis.example.com:6379/0"),
            "redis://***@redis.example.com:6379/0"
        );
        assert_eq!(sanitize_url("redis://:secret@10.0.0.1:6379"), "redis://***@10.0.0.1:6379");
        assert_eq!(sanitize_url("redis://10.0.0.1:6379/2"), "redis://10.0.0.1:6379/2");
        assert_eq!(sanitize_url("not a url"), "not a url");
        // Userinfo shorter than the scheme: everything before '@' is
        // discarded, so the output only changes if the `scheme_end + 3`
        // slice does not skip exactly past "://" (e.g. `+`→`*` mutants).
        assert_eq!(sanitize_url("redis://u:p@h/0"), "redis://***@h/0");
        assert_eq!(sanitize_url("rediss://u:p@h"), "rediss://***@h");
    }

    #[test]
    fn sanitized_error_redacts_embedded_url() {
        let url = "redis://admin:hunter2@cache:6379";
        // redis 0.27 parse errors carry (kind, desc, detail); fabricate one
        // whose detail embedded the raw URL, as a defensive regression case.
        let e: redis::RedisError = (
            redis::ErrorKind::InvalidClientConfig,
            "Redis URL did not parse",
            format!("could not parse {url}"),
        )
            .into();
        let redacted = sanitized_error(&e, &[url]);
        assert!(!redacted.contains("hunter2"), "password must not survive: {redacted}");
        assert!(redacted.contains("redis://***@cache:6379"));
    }

    #[test]
    fn reconnectable_classifies_connection_and_server_errors() {
        // Broken pipe / connection reset after a Redis restart must trigger
        // reconnect-and-retry; server-side errors must surface unchanged.
        let io: redis::RedisError =
            (redis::ErrorKind::Io, "I/O error", "broken pipe".to_string()).into();
        assert!(reconnectable(&io), "broken pipe must be reconnectable: {io}");

        let response: redis::RedisError = (
            redis::ErrorKind::Server(redis::ServerErrorKind::ResponseError),
            "response error",
            "WRONGTYPE Operation against a key holding the wrong kind of value".to_string(),
        )
            .into();
        assert!(
            !reconnectable(&response),
            "server-side errors must not trigger a reconnect: {response}"
        );

        let wrong_type: redis::RedisError = (
            redis::ErrorKind::UnexpectedReturnType,
            "unexpected return type",
            "string value".to_string(),
        )
            .into();
        assert!(
            !reconnectable(&wrong_type),
            "type errors must not trigger a reconnect: {wrong_type}"
        );
    }

    async fn setup_redis() -> (RedisCache, testcontainers::ContainerAsync<GenericImage>) {
        let img = GenericImage::new("redis", "7-alpine")
            .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
            .with_exposed_port(testcontainers::core::ContainerPort::Tcp(6379));
        let container = img.start().await.expect("redis container start");
        let host = container.get_host().await.expect("host");
        let port = container.get_host_port_ipv4(6379).await.expect("port");
        let url = format!("redis://{host}:{port}");
        let cache = RedisCache::connect(&url).await.expect("redis connect");
        (cache, container)
    }

    /// Restart regression rigs pin a fixed host port: testcontainers rolls
    /// the ephemeral published port when a container is stopped and started
    /// again, which would stale the cache's URL (production Redis addresses
    /// are stable, so `RedisCache` reconnects to the same URL by design).
    async fn setup_redis_on_port(
        host_port: u16,
    ) -> (RedisCache, testcontainers::ContainerAsync<GenericImage>) {
        use testcontainers::core::ContainerPort;
        use testcontainers::ImageExt;
        let img = GenericImage::new("redis", "7-alpine")
            .with_wait_for(WaitFor::message_on_stdout("Ready to accept connections"))
            .with_mapped_port(host_port, ContainerPort::Tcp(6379));
        let container = img.start().await.expect("redis container start");
        let url = format!("redis://127.0.0.1:{host_port}");
        let cache = RedisCache::connect(&url).await.expect("redis connect");
        (cache, container)
    }

    #[tokio::test]
    async fn connect_to_unreachable_address_fails_within_connection_timeout() {
        // TEST-NET-3 (203.0.113.0/24) is reserved and unroutable: the TCP SYN
        // is dropped. Without a configured connection timeout this connect
        // would hang indefinitely; it must fail within CONNECTION_TIMEOUT
        // (plus generous slack for slow CI hosts).
        let started = Instant::now();
        let result = RedisCache::connect("redis://203.0.113.1:6379").await;
        assert!(result.is_err(), "connecting to an unroutable address must fail");
        assert!(
            started.elapsed() < CONNECTION_TIMEOUT + Duration::from_secs(20),
            "connect must be bounded by the configured timeout, took {:?}",
            started.elapsed()
        );
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_get_set_delete_roundtrip() {
        let (cache, _container) = setup_redis().await;
        assert_eq!(cache.get("key1").await.unwrap(), None);

        cache.set("key1", b"value1".to_vec(), None).await.unwrap();
        assert_eq!(cache.get("key1").await.unwrap(), Some(b"value1".to_vec()));

        cache.delete("key1").await.unwrap();
        assert_eq!(cache.get("key1").await.unwrap(), None);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_ttl_expiration() {
        let (cache, _container) = setup_redis().await;
        cache
            .set("key1", b"value1".to_vec(), Some(Duration::from_millis(50)))
            .await
            .unwrap();
        assert_eq!(cache.get("key1").await.unwrap(), Some(b"value1".to_vec()));

        tokio::time::sleep(Duration::from_millis(100)).await;
        assert_eq!(cache.get("key1").await.unwrap(), None);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_cas_key_absent() {
        let (cache, _container) = setup_redis().await;
        let result = cache.compare_and_swap("key1", None, b"value1".to_vec()).await.unwrap();
        assert!(result);
        assert_eq!(cache.get("key1").await.unwrap(), Some(b"value1".to_vec()));

        let result2 = cache.compare_and_swap("key1", None, b"value2".to_vec()).await.unwrap();
        assert!(!result2);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_cas_key_present() {
        let (cache, _container) = setup_redis().await;
        cache.set("key1", b"old".to_vec(), None).await.unwrap();

        let result = cache
            .compare_and_swap("key1", Some(b"wrong".to_vec()), b"new".to_vec())
            .await
            .unwrap();
        assert!(!result);

        let result2 = cache
            .compare_and_swap("key1", Some(b"old".to_vec()), b"new".to_vec())
            .await
            .unwrap();
        assert!(result2);
        assert_eq!(cache.get("key1").await.unwrap(), Some(b"new".to_vec()));
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_cas_preserves_existing_ttl() {
        let (cache, _container) = setup_redis().await;
        cache
            .set("short-lived", b"old".to_vec(), Some(Duration::from_millis(100)))
            .await
            .unwrap();
        assert!(cache
            .compare_and_swap("short-lived", Some(b"old".to_vec()), b"new".to_vec())
            .await
            .unwrap());
        tokio::time::sleep(Duration::from_millis(150)).await;
        assert_eq!(cache.get("short-lived").await.unwrap(), None);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_increment_counter() {
        let (cache, _container) = setup_redis().await;

        // Fresh key starts at 1 and gets the TTL.
        assert_eq!(cache.increment("counter", Some(Duration::from_millis(300))).await.unwrap(), 1);
        // Subsequent increments keep counting without touching the TTL.
        assert_eq!(cache.increment("counter", Some(Duration::from_millis(300))).await.unwrap(), 2);
        assert_eq!(cache.increment("counter", None).await.unwrap(), 3);

        // The TTL applied on creation expires the key.
        tokio::time::sleep(Duration::from_millis(500)).await;
        assert_eq!(cache.get("counter").await.unwrap(), None);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_pub_sub_single_handler() {
        let (cache, _container) = setup_redis().await;
        let received = Arc::new(std::sync::Mutex::new(None));
        let received_clone = Arc::clone(&received);

        cache
            .subscribe(
                "chan1",
                Box::new(move |msg| {
                    *received_clone.lock().unwrap() = Some(msg);
                }),
            )
            .await
            .unwrap();

        // Give pubsub a moment to establish
        tokio::time::sleep(Duration::from_millis(50)).await;

        cache.publish("chan1", b"hello".to_vec()).await.unwrap();

        // Wait for message delivery
        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if received.lock().unwrap().is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert_eq!(received.lock().unwrap().clone(), Some(b"hello".to_vec()));
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_pub_sub_multiple_handlers() {
        let (cache, _container) = setup_redis().await;
        let count1 = Arc::new(AtomicUsize::new(0));
        let count2 = Arc::new(AtomicUsize::new(0));
        let c1 = Arc::clone(&count1);
        let c2 = Arc::clone(&count2);

        cache
            .subscribe(
                "chan1",
                Box::new(move |_msg| {
                    c1.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .await
            .unwrap();
        cache
            .subscribe(
                "chan1",
                Box::new(move |_msg| {
                    c2.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .await
            .unwrap();

        tokio::time::sleep(Duration::from_millis(50)).await;

        cache.publish("chan1", b"hello".to_vec()).await.unwrap();

        let deadline = Instant::now() + Duration::from_secs(2);
        while Instant::now() < deadline {
            if count1.load(Ordering::SeqCst) > 0 && count2.load(Ordering::SeqCst) > 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }

        assert_eq!(count1.load(Ordering::SeqCst), 1);
        assert_eq!(count2.load(Ordering::SeqCst), 1);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_get_and_delete_roundtrip() {
        let (cache, _container) = setup_redis().await;
        assert_eq!(cache.get_and_delete("gd").await.unwrap(), None);

        cache.set("gd", b"value1".to_vec(), None).await.unwrap();
        assert_eq!(cache.get_and_delete("gd").await.unwrap(), Some(b"value1".to_vec()));
        assert_eq!(cache.get("gd").await.unwrap(), None);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_compare_and_delete_requires_exact_value() {
        let (cache, _container) = setup_redis().await;
        cache.set("cd", b"old".to_vec(), None).await.unwrap();

        assert!(!cache.compare_and_delete("cd", b"wrong".to_vec()).await.unwrap());
        assert_eq!(cache.get("cd").await.unwrap(), Some(b"old".to_vec()));
        assert!(cache.compare_and_delete("cd", b"old".to_vec()).await.unwrap());
        assert_eq!(cache.get("cd").await.unwrap(), None);
        assert!(!cache.compare_and_delete("cd", b"old".to_vec()).await.unwrap());
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_claim_and_create_is_exact_single_use_and_applies_expiry() {
        let (cache, _container) = setup_redis().await;
        cache
            .set("operation", b"pending".to_vec(), Some(Duration::from_secs(60)))
            .await
            .unwrap();
        assert!(!cache
            .claim_and_create("operation", b"wrong".to_vec(), "request", b"value".to_vec(), None,)
            .await
            .unwrap());
        assert_eq!(cache.get("operation").await.unwrap(), Some(b"pending".to_vec()));
        assert_eq!(cache.get("request").await.unwrap(), None);
        assert!(cache
            .claim_and_create(
                "operation",
                b"pending".to_vec(),
                "request",
                b"value".to_vec(),
                Some(Duration::from_millis(25)),
            )
            .await
            .unwrap());
        assert_eq!(cache.get("operation").await.unwrap(), None);
        assert_eq!(cache.get("request").await.unwrap(), Some(b"value".to_vec()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(cache.get("request").await.unwrap(), None);
        assert!(cache
            .create_if_absent("created", b"first".to_vec(), Some(Duration::from_millis(25)))
            .await
            .unwrap());
        assert!(!cache.create_if_absent("created", b"second".to_vec(), None).await.unwrap());
        assert_eq!(cache.get("created").await.unwrap(), Some(b"first".to_vec()));
        tokio::time::sleep(Duration::from_millis(50)).await;
        assert_eq!(cache.get("created").await.unwrap(), None);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_scan_keys() {
        let (cache, _container) = setup_redis().await;

        cache.set("login-failure:realm-1:alice", b"1".to_vec(), None).await.unwrap();
        cache.set("login-failure:realm-1:bob", b"2".to_vec(), None).await.unwrap();
        cache
            .set("login-failure:realm-2:carol", b"1".to_vec(), Some(Duration::from_secs(60)))
            .await
            .unwrap();
        cache
            .set("login-lockout:realm-1:alice", b"x".to_vec(), Some(Duration::from_secs(60)))
            .await
            .unwrap();
        cache.set("session:realm-1:xyz", b"s".to_vec(), None).await.unwrap();

        let sorted = |mut keys: Vec<String>| {
            keys.sort();
            keys
        };

        assert_eq!(
            sorted(cache.scan_keys("login-failure:realm-1:*").await.unwrap()),
            vec!["login-failure:realm-1:alice", "login-failure:realm-1:bob"]
        );
        assert_eq!(
            sorted(cache.scan_keys("login-*").await.unwrap()),
            vec![
                "login-failure:realm-1:alice",
                "login-failure:realm-1:bob",
                "login-failure:realm-2:carol",
                "login-lockout:realm-1:alice",
            ]
        );
        assert!(cache.scan_keys("login-failure:realm-3:*").await.unwrap().is_empty());

        // Escaped literals (`*`, `?`, `[`, `]`, `\`) match only themselves.
        cache.set("login-failure:realm-1:*:otp", b"1".to_vec(), None).await.unwrap();
        cache
            .set("login-failure:realm-1:[a]l?ce\\:otp", b"1".to_vec(), None)
            .await
            .unwrap();
        for username in ["*", "[a]l?ce\\"] {
            let prefix = format!("login-failure:realm-1:{username}:");
            let pattern = format!("{}*", issuerd_core::escape_scan_pattern(&prefix));
            assert_eq!(cache.scan_keys(&pattern).await.unwrap(), vec![format!("{prefix}otp")]);
        }
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_reconnects_after_server_restart() {
        let (cache, container) = setup_redis_on_port(36379).await;
        cache.set("k", b"v".to_vec(), None).await.unwrap();
        assert_eq!(cache.get("k").await.unwrap(), Some(b"v".to_vec()));

        container.stop_with_timeout(Some(1)).await.expect("stop redis");
        // While the server is down every operation surfaces an error (no panic).
        assert!(cache.get("k").await.is_err());

        container.start().await.expect("start redis");

        // Operations keep failing while Redis is down; once it answers again,
        // the next call must succeed through the reconnect path without
        // recreating the cache. Poll readiness instead of racing the server's
        // startup (Docker Desktop re-binds the published port asynchronously).
        let mut healed = false;
        let deadline = Instant::now() + Duration::from_secs(20);
        while Instant::now() < deadline {
            if cache.get("k").await.is_ok() {
                healed = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
        assert!(healed, "cache did not self-heal after the Redis restart");

        // The new connection keeps working for writes and scripts.
        cache.set("k2", b"v2".to_vec(), Some(Duration::from_secs(60))).await.unwrap();
        assert_eq!(cache.get("k2").await.unwrap(), Some(b"v2".to_vec()));
        assert_eq!(cache.increment("ctr", None).await.unwrap(), 1);
    }

    #[tokio::test]
    #[ignore = "requires Docker"]
    async fn redis_pub_sub_resubscribes_after_server_restart() {
        let (cache, container) = setup_redis_on_port(36380).await;
        let received = Arc::new(AtomicUsize::new(0));
        let count = Arc::clone(&received);
        cache
            .subscribe(
                "chan-restart",
                Box::new(move |_msg| {
                    count.fetch_add(1, Ordering::SeqCst);
                }),
            )
            .await
            .unwrap();
        tokio::time::sleep(Duration::from_millis(50)).await;
        cache.publish("chan-restart", b"before".to_vec()).await.unwrap();

        container.stop_with_timeout(Some(1)).await.expect("stop redis");
        container.start().await.expect("start redis");

        let deadline = Instant::now() + Duration::from_secs(20);
        let mut redelivered = false;
        while Instant::now() < deadline {
            // Publishes while the server is still coming back fail; keep trying.
            let _ = cache.publish("chan-restart", b"after".to_vec()).await;
            if received.load(Ordering::SeqCst) >= 2 {
                redelivered = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
        }
        assert!(
            redelivered,
            "expected the handler to receive a message after resubscribe, got {}",
            received.load(Ordering::SeqCst)
        );
    }
}
