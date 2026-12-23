//! Zentinel WAF Agent Library
//!
//! A next-generation Web Application Firewall agent for Zentinel proxy that detects
//! and blocks common web attacks with anomaly-based scoring to reduce false positives.
//!
//! # Features
//!
//! - **200+ Detection Rules**: SQLi, XSS, command injection, SSTI, SSRF, and more
//! - **Anomaly Scoring**: Cumulative risk scores instead of binary block/allow
//! - **Rule Management**: Enable/disable rules, exclusions, overrides
//! - **Low False Positives**: Context-aware scoring with configurable thresholds
//!
//! # Example
//!
//! ```ignore
//! use zentinel_agent_waf::{WafAgent, WafConfig};
//! use zentinel_agent_protocol::v2::UdsAgentServerV2;
//!
//! let config = WafConfig::default();
//! let agent = WafAgent::new(config)?;
//! let server = UdsAgentServerV2::new("waf", "/tmp/waf.sock", Box::new(agent));
//! server.run().await?;
//! ```

pub mod api;
pub mod automata;
pub mod bot;
pub mod config;
pub mod configure;
pub mod credential;
pub mod detection;
pub mod engine;
pub mod federated;
pub mod intel;
pub mod metrics;
pub mod ml;
pub mod plugin;
pub mod rules;
pub mod scoring;
pub mod sensitive;
pub mod streaming;
pub mod supplychain;
pub mod vpatching;

// Re-exports for convenience
pub use config::{ScoringConfig, WafConfig, WafConfigJson, WebSocketConfig};
pub use detection::{AnomalyScore, Detection, WafDecision};
pub use engine::WafEngine;
pub use rules::{AttackType, Confidence, Rule, Severity};

use anyhow::Result;
use base64::Engine as Base64Engine;
use std::collections::HashMap;
use std::sync::Arc;
use tokio::sync::RwLock;
use tracing::{debug, info, warn};

use zentinel_agent_protocol::{
    AgentResponse, AuditMetadata, EventType, HeaderOp, RequestBodyChunkEvent, RequestCompleteEvent,
    RequestHeadersEvent, ResponseBodyChunkEvent, ResponseHeadersEvent, WebSocketFrameEvent,
};

use zentinel_agent_protocol::v2::{
    AgentCapabilities, AgentFeatures, AgentHandlerV2, CounterMetric, DrainReason, GaugeMetric,
    HealthStatus as V2HealthStatus, MetricsReport, ShutdownReason,
};

use std::sync::atomic::{AtomicU64, Ordering};

/// Body accumulator for tracking in-progress bodies (buffered mode)
#[derive(Debug, Default)]
struct BodyAccumulator {
    data: Vec<u8>,
    /// Whether the body went over `max-body-size`. The part held by then was
    /// dropped without inspection; what follows is held and inspected on its
    /// own.
    over_limit: bool,
}

/// Audit tag and reason code of a body that went over `max-body-size`, and so
/// was not inspected as a whole.
const BODY_TOO_LARGE_TAG: &str = "body-too-large";
const BODY_TOO_LARGE_REASON: &str = "BODY_TOO_LARGE";

/// Mark `response` as the answer for a body that went over `max-body-size`,
/// next to whatever else its audit metadata says. The decision is unchanged.
/// `location` is `body` or `response_body`.
fn tag_body_too_large(mut response: AgentResponse, location: &str) -> AgentResponse {
    for tag in ["waf", location, BODY_TOO_LARGE_TAG] {
        if !response.audit.tags.iter().any(|t| t == tag) {
            response.audit.tags.push(tag.to_string());
        }
    }
    response
        .audit
        .reason_codes
        .push(BODY_TOO_LARGE_REASON.to_string());
    response
}

/// Body inspection state - either buffered or streaming
enum BodyInspectionState {
    /// Buffered mode - accumulate full body before inspection
    Buffered(BodyAccumulator),
    /// Streaming mode - inspect incrementally with overlap buffer
    Streaming(streaming::StreamingInspector),
}

impl Default for BodyInspectionState {
    fn default() -> Self {
        BodyInspectionState::Buffered(BodyAccumulator::default())
    }
}

/// WebSocket message accumulator for fragmented messages
///
/// WebSocket messages can be split across multiple frames. This accumulator
/// collects frames until the FIN bit is set, then inspects the complete message.
#[derive(Debug, Default)]
struct WebSocketMessageAccumulator {
    /// Accumulated message data
    data: Vec<u8>,
    /// Opcode of the first frame (determines message type) - used for Debug
    #[allow(dead_code)]
    opcode: String,
    /// Whether this is a client-to-server message - used for Debug
    #[allow(dead_code)]
    client_to_server: bool,
    /// Number of frames accumulated
    frame_count: u64,
}

impl WebSocketMessageAccumulator {
    fn new(opcode: String, client_to_server: bool) -> Self {
        Self {
            data: Vec::new(),
            opcode,
            client_to_server,
            frame_count: 0,
        }
    }
}

/// A login attempt waiting for its response, which says whether it failed.
#[derive(Debug)]
struct PendingLogin {
    client_ip: String,
    /// From the request body, when it names one (buffered body inspection).
    username: Option<String>,
    started: std::time::Instant,
}

/// Most login attempts tracked while waiting for their responses. Beyond
/// this, further attempts are still prechecked but their outcome is not
/// recorded until some complete.
const PENDING_LOGINS_MAX: usize = 10_000;

/// A login whose response has not arrived after this long is forgotten (the
/// proxy sends no response event for a request another agent blocked).
const PENDING_LOGIN_MAX_AGE: std::time::Duration = std::time::Duration::from_secs(120);

/// Key for tracking WebSocket messages (per connection + direction)
#[derive(Debug, Clone, Hash, PartialEq, Eq)]
struct WebSocketKey {
    correlation_id: String,
    client_to_server: bool,
}

/// Health status for the WAF agent
///
/// Used for readiness/liveness probes in container orchestration.
#[derive(Debug, Clone, Default)]
pub struct HealthStatus {
    /// Overall health - true if all components are functional
    pub healthy: bool,
    /// Whether the WAF engine lock is acquirable
    pub engine_ok: bool,
    /// Number of rules loaded
    pub rule_count: usize,
    /// Current paranoia level
    pub paranoia_level: u8,
    /// Number of pending request body inspections
    pub pending_requests: usize,
    /// Number of pending response body inspections
    pub pending_responses: usize,
    /// List of issues encountered
    pub issues: Vec<String>,
}

impl HealthStatus {
    /// Returns true if the agent is healthy and ready to serve requests
    pub fn is_healthy(&self) -> bool {
        self.healthy
    }
}

/// Metrics counters for v2 protocol reporting
#[derive(Debug, Default)]
pub struct WafMetrics {
    /// Total requests processed
    pub requests_total: AtomicU64,
    /// Total requests blocked
    pub blocks_total: AtomicU64,
    /// Total detections by attack type
    pub detections_sqli: AtomicU64,
    pub detections_xss: AtomicU64,
    pub detections_path_traversal: AtomicU64,
    pub detections_command_injection: AtomicU64,
    pub detections_other: AtomicU64,
}

impl WafMetrics {
    /// Increment detection counter by attack type
    fn increment_detection(&self, attack_type: &AttackType) {
        match attack_type {
            AttackType::SqlInjection => self.detections_sqli.fetch_add(1, Ordering::Relaxed),
            AttackType::Xss => self.detections_xss.fetch_add(1, Ordering::Relaxed),
            AttackType::PathTraversal => self
                .detections_path_traversal
                .fetch_add(1, Ordering::Relaxed),
            AttackType::CommandInjection => self
                .detections_command_injection
                .fetch_add(1, Ordering::Relaxed),
            _ => self.detections_other.fetch_add(1, Ordering::Relaxed),
        };
    }
}

/// What a Configure event did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConfigureOutcome {
    /// The effective configuration is the one already active; nothing changed.
    Unchanged,
    /// A new configuration is active; `changed` names the keys that differ.
    Applied { changed: Vec<String> },
}

/// WAF agent implementing the Zentinel agent protocol
pub struct WafAgent {
    engine: Arc<RwLock<WafEngine>>,
    pending_request_bodies: Arc<RwLock<HashMap<String, BodyInspectionState>>>,
    pending_response_bodies: Arc<RwLock<HashMap<String, BodyAccumulator>>>,
    /// WebSocket message accumulators for fragmented messages
    pending_websocket_messages: Arc<RwLock<HashMap<WebSocketKey, WebSocketMessageAccumulator>>>,
    /// Login attempts waiting for their response status (credential
    /// protection), by correlation ID
    pending_logins: Arc<RwLock<HashMap<String, PendingLogin>>>,
    /// Metrics counters for v2 protocol reporting
    metrics: Arc<WafMetrics>,
}

impl WafAgent {
    /// Create a new WAF agent with the given configuration
    pub fn new(config: WafConfig) -> Result<Self> {
        let engine = WafEngine::new(config)?;
        Ok(Self {
            engine: Arc::new(RwLock::new(engine)),
            pending_request_bodies: Arc::new(RwLock::new(HashMap::new())),
            pending_response_bodies: Arc::new(RwLock::new(HashMap::new())),
            pending_websocket_messages: Arc::new(RwLock::new(HashMap::new())),
            pending_logins: Arc::new(RwLock::new(HashMap::new())),
            metrics: Arc::new(WafMetrics::default()),
        })
    }

    /// Reconfigure the WAF engine with new settings
    ///
    /// Runtime state of components whose settings are unchanged carries over.
    pub async fn reconfigure(&self, config: WafConfig) -> Result<()> {
        let mut new_engine = WafEngine::new(config)?;
        let mut engine = self.engine.write().await;
        new_engine.carry_state_from(&mut engine);
        *engine = new_engine;
        Ok(())
    }

    /// Number of IPs credential protection is tracking (0 if unavailable).
    pub async fn credential_tracked_ips(&self) -> usize {
        self.engine
            .read()
            .await
            .credential_stats()
            .map(|s| s.tracked_ips)
            .unwrap_or(0)
    }

    /// Records a login attempt with credential protection; true if blocked.
    pub async fn check_credential_attempt(
        &self,
        path: &str,
        ip: &str,
        username: &str,
        success: bool,
    ) -> bool {
        self.engine
            .read()
            .await
            .check_credential_attempt(path, ip, username, success)
            .0
    }

    /// Applies a Configure event from the proxy.
    ///
    /// - The block is merged onto the current settings (the CLI flags at
    ///   startup): a key the block leaves out keeps its current value.
    /// - A key the agent does not know, or a value of the wrong type, rejects
    ///   the whole configure and the current settings stay in force.
    /// - If the result equals the current settings, nothing happens; the
    ///   proxy sends the same block on every connection.
    /// - Otherwise a new engine is built and keeps the runtime state of each
    ///   component whose settings did not change. Pending bodies are kept.
    pub async fn apply_config(&self, config: &serde_json::Value) -> Result<ConfigureOutcome> {
        if !config.is_object() {
            anyhow::bail!("the configuration must be an object, got {config}");
        }
        let mut engine = self.engine.write().await;
        let current = serde_json::to_value(WafConfigJson::from(&engine.config))?;
        let mut merged = current.clone();
        configure::merge(&mut merged, config);
        let parsed: WafConfigJson = serde_json::from_value(merged)
            .map_err(|e| anyhow::anyhow!("invalid WAF configuration: {e}"))?;
        let new_config: WafConfig = parsed.into();
        let effective = serde_json::to_value(WafConfigJson::from(&new_config))?;
        if configure::config_hash(&effective) == configure::config_hash(&current) {
            return Ok(ConfigureOutcome::Unchanged);
        }
        let changed = configure::changed_keys(&current, &effective);
        let mut new_engine = WafEngine::new(new_config)?;
        new_engine.carry_state_from(&mut engine);
        *engine = new_engine;
        Ok(ConfigureOutcome::Applied { changed })
    }

    /// The active configuration, in the JSON form a Configure event uses.
    pub async fn active_config(&self) -> serde_json::Value {
        serde_json::to_value(WafConfigJson::from(&self.engine.read().await.config))
            .unwrap_or_default()
    }

    /// Health check for the WAF agent
    ///
    /// Returns a HealthStatus indicating whether all components are functional.
    /// Use this for readiness/liveness probes in container orchestration.
    pub async fn health_check(&self) -> HealthStatus {
        let mut status = HealthStatus::default();

        // Check engine lock is acquirable
        match tokio::time::timeout(std::time::Duration::from_millis(100), self.engine.read()).await
        {
            Ok(engine) => {
                status.engine_ok = true;
                status.rule_count = engine.rules().len();
                status.paranoia_level = engine.config.paranoia_level;
            }
            Err(_) => {
                status.engine_ok = false;
                status.issues.push("Engine lock timeout".to_string());
            }
        }

        // Check pending bodies maps are accessible
        match tokio::time::timeout(
            std::time::Duration::from_millis(50),
            self.pending_request_bodies.read(),
        )
        .await
        {
            Ok(pending) => {
                status.pending_requests = pending.len();
            }
            Err(_) => {
                status
                    .issues
                    .push("Request bodies lock timeout".to_string());
            }
        }

        match tokio::time::timeout(
            std::time::Duration::from_millis(50),
            self.pending_response_bodies.read(),
        )
        .await
        {
            Ok(pending) => {
                status.pending_responses = pending.len();
            }
            Err(_) => {
                status
                    .issues
                    .push("Response bodies lock timeout".to_string());
            }
        }

        status.healthy = status.engine_ok && status.issues.is_empty();
        status
    }

    /// Process detections and make a decision based on scoring
    fn make_decision(
        &self,
        engine: &WafEngine,
        detections: Vec<Detection>,
        location_type: &str,
    ) -> (WafDecision, Vec<Detection>) {
        // Track metrics - increment request counter
        self.metrics.requests_total.fetch_add(1, Ordering::Relaxed);

        if detections.is_empty() {
            return (WafDecision::Allow, detections);
        }

        let decision = scoring::decide(
            &detections,
            engine.rules(),
            &engine.config.scoring,
            engine.config.block_mode,
        );

        // Track detection metrics by attack type
        for detection in &detections {
            self.metrics.increment_detection(&detection.attack_type);
        }

        // Track block metrics
        if decision.is_block() {
            self.metrics.blocks_total.fetch_add(1, Ordering::Relaxed);
        }

        // Log detections
        for detection in &detections {
            let level = if decision.is_block() {
                "BLOCK"
            } else {
                "DETECT"
            };
            warn!(
                rule_id = detection.rule_id,
                rule_name = %detection.rule_name,
                attack_type = %detection.attack_type,
                location = %detection.location,
                matched = %detection.matched_value,
                level = level,
                "WAF detection in {}", location_type
            );
        }

        (decision, detections)
    }

    /// The response for a login attempt credential protection refuses: 429
    /// in block mode, an allow marked `X-WAF-Detected` in detect-only mode.
    fn credential_response(
        &self,
        engine: &WafEngine,
        detections: &[Detection],
        client_ip: &str,
    ) -> AgentResponse {
        let rule_ids: Vec<String> = detections.iter().map(|d| d.rule_id.to_string()).collect();
        for detection in detections {
            self.metrics.increment_detection(&detection.attack_type);
        }
        let audit = |outcome: &str| AuditMetadata {
            tags: vec![
                "waf".to_string(),
                "credential-stuffing".to_string(),
                outcome.to_string(),
            ],
            rule_ids: rule_ids.clone(),
            reason_codes: detections.iter().map(|d| d.matched_value.clone()).collect(),
            ..Default::default()
        };
        if engine.config.block_mode {
            self.metrics.blocks_total.fetch_add(1, Ordering::Relaxed);
            warn!(
                client_ip = client_ip,
                rules = %rule_ids.join(","),
                "Login attempt refused by credential protection"
            );
            AgentResponse::block(429, Some("Too Many Requests".to_string()))
                .add_response_header(HeaderOp::Set {
                    name: "X-WAF-Blocked".to_string(),
                    value: "true".to_string(),
                })
                .add_response_header(HeaderOp::Set {
                    name: "X-WAF-Rule".to_string(),
                    value: rule_ids.first().cloned().unwrap_or_default(),
                })
                .add_response_header(HeaderOp::Set {
                    name: "Retry-After".to_string(),
                    value: engine.config.credential_protection.window_secs.to_string(),
                })
                .with_audit(audit("blocked"))
        } else {
            warn!(
                client_ip = client_ip,
                rules = %rule_ids.join(","),
                "Login attempt over the credential-protection limit (detect-only)"
            );
            AgentResponse::default_allow()
                .add_request_header(HeaderOp::Set {
                    name: "X-WAF-Detected".to_string(),
                    value: rule_ids.join(","),
                })
                .with_audit(audit("detected"))
        }
    }

    /// Credential protection for a request's headers: refuse a login attempt
    /// the client has no failures left for, or remember it until its
    /// response says whether it failed. `None` lets the request continue.
    async fn credential_on_request(
        &self,
        engine: &WafEngine,
        event: &RequestHeadersEvent,
        path_only: &str,
    ) -> Option<AgentResponse> {
        if !engine.is_login_request(&event.method, path_only) {
            return None;
        }
        let client_ip = &event.metadata.client_ip;
        let detections = engine.credential_precheck(client_ip, None);
        if !detections.is_empty() {
            return Some(self.credential_response(engine, &detections, client_ip));
        }

        let now = std::time::Instant::now();
        let mut pending = self.pending_logins.write().await;
        if pending.len() >= PENDING_LOGINS_MAX {
            pending.retain(|_, login| now.duration_since(login.started) <= PENDING_LOGIN_MAX_AGE);
        }
        if pending.len() < PENDING_LOGINS_MAX {
            pending.insert(
                event.metadata.correlation_id.clone(),
                PendingLogin {
                    client_ip: client_ip.clone(),
                    username: None,
                    started: now,
                },
            );
        } else {
            warn!("Too many login attempts in flight; not recording this one's outcome");
        }
        None
    }

    /// Credential protection for a login's full body: note the username and
    /// refuse the attempt if that account has no failures left.
    async fn credential_on_body(
        &self,
        engine: &WafEngine,
        correlation_id: &str,
        body: &[u8],
    ) -> Option<AgentResponse> {
        let mut pending = self.pending_logins.write().await;
        let login = pending.get_mut(correlation_id)?;
        let username = engine.login_username(body)?;
        let detections = engine.credential_precheck(&login.client_ip, Some(&username));
        if !detections.is_empty() {
            let login = pending.remove(correlation_id)?;
            drop(pending);
            return Some(self.credential_response(engine, &detections, &login.client_ip));
        }
        login.username = Some(username);
        None
    }

    /// Build response based on decision
    fn build_response(
        &self,
        decision: WafDecision,
        detections: &[Detection],
        tags: Vec<String>,
    ) -> AgentResponse {
        let rule_ids: Vec<String> = detections.iter().map(|d| d.rule_id.to_string()).collect();

        match decision {
            WafDecision::Allow => AgentResponse::default_allow(),

            WafDecision::AllowWithWarning { score } => {
                info!(
                    detections = detections.len(),
                    score = score.total,
                    "WAF detections (below block threshold)"
                );
                AgentResponse::default_allow()
                    .add_request_header(HeaderOp::Set {
                        name: "X-WAF-Detected".to_string(),
                        value: rule_ids.join(","),
                    })
                    .add_request_header(HeaderOp::Set {
                        name: "X-WAF-Score".to_string(),
                        value: score.total.to_string(),
                    })
                    .with_audit(AuditMetadata {
                        tags: [tags, vec!["detected".to_string()]].concat(),
                        rule_ids,
                        ..Default::default()
                    })
            }

            WafDecision::Block { score } => {
                info!(
                    detections = detections.len(),
                    score = score.total,
                    first_rule = detections.first().map(|d| d.rule_id).unwrap_or(0),
                    "Request blocked by WAF"
                );
                AgentResponse::block(403, Some("Forbidden".to_string()))
                    .add_response_header(HeaderOp::Set {
                        name: "X-WAF-Blocked".to_string(),
                        value: "true".to_string(),
                    })
                    .add_response_header(HeaderOp::Set {
                        name: "X-WAF-Rule".to_string(),
                        value: rule_ids.first().cloned().unwrap_or_default(),
                    })
                    .add_response_header(HeaderOp::Set {
                        name: "X-WAF-Score".to_string(),
                        value: score.total.to_string(),
                    })
                    .with_audit(AuditMetadata {
                        tags: [tags, vec!["blocked".to_string()]].concat(),
                        rule_ids,
                        ..Default::default()
                    })
            }
        }
    }
}

/// Version from Cargo.toml
const VERSION: &str = env!("CARGO_PKG_VERSION");

#[async_trait::async_trait]
impl AgentHandlerV2 for WafAgent {
    /// Get agent capabilities for v2 protocol handshake
    fn capabilities(&self) -> AgentCapabilities {
        AgentCapabilities::new("zentinel-waf-agent", "Zentinel WAF Agent", VERSION)
            .with_event(EventType::RequestHeaders)
            .with_event(EventType::RequestBodyChunk)
            .with_event(EventType::ResponseHeaders)
            .with_event(EventType::ResponseBodyChunk)
            .with_event(EventType::WebSocketFrame)
            .with_event(EventType::Configure)
            .with_features(AgentFeatures {
                streaming_body: true,
                websocket: true,
                config_push: true,
                metrics_export: true,
                health_reporting: true,
                cancellation: true,
                concurrent_requests: 100,
                flow_control: false,
                guardrails: false,
            })
    }

    /// Get current health status for v2 protocol
    fn health_status(&self) -> V2HealthStatus {
        V2HealthStatus::healthy("zentinel-waf-agent")
    }

    /// Get current metrics report for v2 protocol
    fn metrics_report(&self) -> Option<MetricsReport> {
        let mut report = MetricsReport::new("zentinel-waf-agent", 10_000);

        // Add counter metrics
        report.counters.push(CounterMetric::new(
            "waf_requests_total",
            self.metrics.requests_total.load(Ordering::Relaxed),
        ));
        report.counters.push(CounterMetric::new(
            "waf_blocks_total",
            self.metrics.blocks_total.load(Ordering::Relaxed),
        ));

        // Add detection counters by attack type
        let mut sqli_counter = CounterMetric::new(
            "waf_detections_total",
            self.metrics.detections_sqli.load(Ordering::Relaxed),
        );
        sqli_counter
            .labels
            .insert("attack_type".to_string(), "sqli".to_string());
        report.counters.push(sqli_counter);

        let mut xss_counter = CounterMetric::new(
            "waf_detections_total",
            self.metrics.detections_xss.load(Ordering::Relaxed),
        );
        xss_counter
            .labels
            .insert("attack_type".to_string(), "xss".to_string());
        report.counters.push(xss_counter);

        let mut path_traversal_counter = CounterMetric::new(
            "waf_detections_total",
            self.metrics
                .detections_path_traversal
                .load(Ordering::Relaxed),
        );
        path_traversal_counter
            .labels
            .insert("attack_type".to_string(), "path_traversal".to_string());
        report.counters.push(path_traversal_counter);

        let mut cmd_injection_counter = CounterMetric::new(
            "waf_detections_total",
            self.metrics
                .detections_command_injection
                .load(Ordering::Relaxed),
        );
        cmd_injection_counter
            .labels
            .insert("attack_type".to_string(), "command_injection".to_string());
        report.counters.push(cmd_injection_counter);

        let mut other_counter = CounterMetric::new(
            "waf_detections_total",
            self.metrics.detections_other.load(Ordering::Relaxed),
        );
        other_counter
            .labels
            .insert("attack_type".to_string(), "other".to_string());
        report.counters.push(other_counter);

        // Add gauge for current score (placeholder - would need to track per-request)
        report
            .gauges
            .push(GaugeMetric::new("waf_current_score", 0.0));

        Some(report)
    }

    /// Handle a configuration update from the proxy
    ///
    /// See [`WafAgent::apply_config`]. The config itself is never logged: it
    /// can carry secrets. Its hash and the names of changed keys are.
    async fn on_configure(&self, config: serde_json::Value, version: Option<String>) -> bool {
        let hash = configure::config_hash(&config);
        match self.apply_config(&config).await {
            Ok(ConfigureOutcome::Unchanged) => {
                debug!(config_version = ?version, config_hash = %hash, "Configuration unchanged");
                true
            }
            Ok(ConfigureOutcome::Applied { changed }) => {
                info!(
                    config_version = ?version,
                    config_hash = %hash,
                    changed_keys = ?changed,
                    "WAF configuration applied"
                );
                true
            }
            Err(e) => {
                warn!(
                    config_version = ?version,
                    config_hash = %hash,
                    error = %e,
                    "Rejected WAF configuration; keeping the current one"
                );
                false
            }
        }
    }

    /// Handle a shutdown request from the proxy
    async fn on_shutdown(&self, reason: ShutdownReason, grace_period_ms: u64) {
        info!(
            reason = ?reason,
            grace_period_ms = grace_period_ms,
            "Received shutdown request"
        );
        // Clean up pending bodies
        self.pending_request_bodies.write().await.clear();
        self.pending_response_bodies.write().await.clear();
        self.pending_websocket_messages.write().await.clear();
    }

    /// Handle a drain request from the proxy
    async fn on_drain(&self, duration_ms: u64, reason: DrainReason) {
        info!(
            reason = ?reason,
            duration_ms = duration_ms,
            "Received drain request - stopping acceptance of new requests"
        );
        // In drain mode, we continue processing existing requests but don't accept new ones
        // The proxy handles this at the transport level
    }

    async fn on_request_headers(&self, event: RequestHeadersEvent) -> AgentResponse {
        let engine = self.engine.read().await;
        let path = &event.uri;

        // Check exclusions
        if engine.is_excluded(path) {
            debug!(path = path, "Path excluded from WAF");
            return AgentResponse::default_allow();
        }

        // Extract query string from path
        let (path_only, query) = path
            .split_once('?')
            .map(|(p, q)| (p, Some(q)))
            .unwrap_or((path, None));

        // Check request
        let detections = engine.check_request(path_only, query, &event.headers);

        let (decision, detections) = self.make_decision(&engine, detections, "headers");
        if decision.is_block() {
            return self.build_response(decision, &detections, vec!["waf".to_string()]);
        }

        // Credential-stuffing protection for login attempts
        if let Some(response) = self.credential_on_request(&engine, &event, path_only).await {
            return response;
        }

        self.build_response(decision, &detections, vec!["waf".to_string()])
    }

    async fn on_response_headers(&self, event: ResponseHeadersEvent) -> AgentResponse {
        // The response to a login attempt says whether it failed.
        let login = self
            .pending_logins
            .write()
            .await
            .remove(&event.correlation_id);
        if let Some(login) = login {
            let engine = self.engine.read().await;
            let detections = engine.record_credential_outcome(
                &login.client_ip,
                login.username.as_deref(),
                event.status,
            );
            for detection in &detections {
                warn!(
                    rule_id = detection.rule_id,
                    rule_name = %detection.rule_name,
                    client_ip = %login.client_ip,
                    "Credential-stuffing detection"
                );
            }
        }
        AgentResponse::default_allow()
    }

    async fn on_request_body_chunk(&self, event: RequestBodyChunkEvent) -> AgentResponse {
        let engine = self.engine.read().await;

        // Skip if body inspection is disabled
        if !engine.config.body_inspection_enabled {
            return AgentResponse::default_allow();
        }

        // Decode base64 chunk
        let chunk = match base64::engine::general_purpose::STANDARD.decode(&event.data) {
            Ok(data) => data,
            Err(e) => {
                warn!(error = %e, "Failed to decode body chunk");
                return AgentResponse::default_allow();
            }
        };

        let mut pending = self.pending_request_bodies.write().await;

        // Get or create inspection state
        // Use streaming mode if enabled and this is the first chunk
        let state = pending
            .entry(event.correlation_id.clone())
            .or_insert_with(|| {
                if engine.config.streaming.enabled {
                    BodyInspectionState::Streaming(streaming::StreamingInspector::new(
                        &engine.config.streaming,
                    ))
                } else {
                    BodyInspectionState::Buffered(BodyAccumulator::default())
                }
            });

        match state {
            BodyInspectionState::Buffered(accumulator) => {
                // Check size limit before accumulating
                if accumulator.data.len() + chunk.len() > engine.config.max_body_size {
                    // One line per body, however often the rest goes over
                    if !accumulator.over_limit {
                        info!(
                            correlation_id = %event.correlation_id,
                            current_size = accumulator.data.len(),
                            chunk_size = chunk.len(),
                            max_size = engine.config.max_body_size,
                            "Request body exceeds max-body-size, not inspected as a whole"
                        );
                    }
                    if event.is_last {
                        pending.remove(&event.correlation_id);
                    } else {
                        *accumulator = BodyAccumulator {
                            data: Vec::new(),
                            over_limit: true,
                        };
                    }
                    return tag_body_too_large(AgentResponse::default_allow(), "body");
                }

                accumulator.data.extend(chunk);

                // If this is the last chunk, inspect the full body
                if event.is_last {
                    if let Some(BodyInspectionState::Buffered(body_data)) =
                        pending.remove(&event.correlation_id)
                    {
                        let body_str = String::from_utf8_lossy(&body_data.data);

                        debug!(
                            correlation_id = %event.correlation_id,
                            body_size = body_data.data.len(),
                            "Inspecting request body (buffered mode)"
                        );

                        let detections = engine.check_body(&body_str);
                        let (decision, detections) =
                            self.make_decision(&engine, detections, "body");
                        if !decision.is_block() {
                            drop(pending);
                            if let Some(response) = self
                                .credential_on_body(&engine, &event.correlation_id, &body_data.data)
                                .await
                            {
                                return if body_data.over_limit {
                                    tag_body_too_large(response, "body")
                                } else {
                                    response
                                };
                            }
                        }
                        let response = self.build_response(
                            decision,
                            &detections,
                            vec!["waf".to_string(), "body".to_string()],
                        );
                        return if body_data.over_limit {
                            tag_body_too_large(response, "body")
                        } else {
                            response
                        };
                    }
                }

                AgentResponse::default_allow()
            }

            BodyInspectionState::Streaming(inspector) => {
                // Check if already terminated early
                if inspector.is_terminated() {
                    // Already decided to block - maintain decision
                    if event.is_last {
                        let result = pending.remove(&event.correlation_id);
                        if let Some(BodyInspectionState::Streaming(inspector)) = result {
                            let streaming_result = inspector.finalize();
                            info!(
                                correlation_id = %event.correlation_id,
                                bytes_processed = streaming_result.bytes_processed,
                                detections = streaming_result.detections.len(),
                                score = streaming_result.score.total,
                                "Early termination - body inspection complete"
                            );
                            let (decision, detections) =
                                self.make_decision(&engine, streaming_result.detections, "body");
                            return self.build_response(
                                decision,
                                &detections,
                                vec![
                                    "waf".to_string(),
                                    "body".to_string(),
                                    "streaming".to_string(),
                                ],
                            );
                        }
                    }
                    return AgentResponse::default_allow();
                }

                // Prepare chunk for inspection (includes overlap from previous chunk)
                if let Some(inspection_text) = inspector.prepare_chunk(&chunk) {
                    // Inspect the chunk
                    let detections = engine.check_body(&inspection_text);

                    // Add detections and check for early termination
                    let location_weight = engine.config.scoring.location_weights.body;
                    if !inspector.add_detections_with_weights(detections, location_weight, 1.0) {
                        // Early termination triggered
                        info!(
                            correlation_id = %event.correlation_id,
                            bytes_processed = inspector.bytes_processed(),
                            score = inspector.score().total,
                            "Early termination triggered - score threshold exceeded"
                        );

                        // If not last chunk, just return allow and wait for final chunk
                        if !event.is_last {
                            return AgentResponse::default_allow();
                        }
                    }
                }

                // If this is the last chunk, finalize and make decision
                if event.is_last {
                    if let Some(BodyInspectionState::Streaming(inspector)) =
                        pending.remove(&event.correlation_id)
                    {
                        let streaming_result = inspector.finalize();

                        debug!(
                            correlation_id = %event.correlation_id,
                            bytes_processed = streaming_result.bytes_processed,
                            detections = streaming_result.detections.len(),
                            score = streaming_result.score.total,
                            duration_ms = streaming_result.duration.as_millis(),
                            "Streaming body inspection complete"
                        );

                        let (decision, detections) =
                            self.make_decision(&engine, streaming_result.detections, "body");
                        return self.build_response(
                            decision,
                            &detections,
                            vec![
                                "waf".to_string(),
                                "body".to_string(),
                                "streaming".to_string(),
                            ],
                        );
                    }
                }

                AgentResponse::default_allow()
            }
        }
    }

    async fn on_response_body_chunk(&self, event: ResponseBodyChunkEvent) -> AgentResponse {
        let engine = self.engine.read().await;

        // Skip if response inspection is disabled
        if !engine.config.response_inspection_enabled {
            return AgentResponse::default_allow();
        }

        // Decode base64 chunk
        let chunk = match base64::engine::general_purpose::STANDARD.decode(&event.data) {
            Ok(data) => data,
            Err(e) => {
                warn!(error = %e, "Failed to decode response body chunk");
                return AgentResponse::default_allow();
            }
        };

        // Accumulate chunk
        let mut pending = self.pending_response_bodies.write().await;
        let accumulator = pending
            .entry(event.correlation_id.clone())
            .or_insert_with(BodyAccumulator::default);

        // Check size limit before accumulating
        if accumulator.data.len() + chunk.len() > engine.config.max_body_size {
            if !accumulator.over_limit {
                info!(
                    correlation_id = %event.correlation_id,
                    current_size = accumulator.data.len(),
                    chunk_size = chunk.len(),
                    max_size = engine.config.max_body_size,
                    "Response body exceeds max-body-size, not inspected as a whole"
                );
            }
            if event.is_last {
                pending.remove(&event.correlation_id);
            } else {
                *accumulator = BodyAccumulator {
                    data: Vec::new(),
                    over_limit: true,
                };
            }
            return tag_body_too_large(AgentResponse::default_allow(), "response_body");
        }

        accumulator.data.extend(chunk);

        // If this is the last chunk, inspect the full body
        if event.is_last {
            let body_data = match pending.remove(&event.correlation_id) {
                Some(data) => data,
                None => {
                    warn!(
                        correlation_id = %event.correlation_id,
                        "Response body correlation ID not found, skipping inspection"
                    );
                    return AgentResponse::default_allow();
                }
            };
            let body_str = String::from_utf8_lossy(&body_data.data);

            debug!(
                correlation_id = %event.correlation_id,
                body_size = body_data.data.len(),
                "Inspecting response body"
            );

            let detections = engine.check(&body_str, "response_body");

            if !detections.is_empty() {
                // Log detections for response bodies (cannot block)
                for detection in &detections {
                    warn!(
                        rule_id = detection.rule_id,
                        rule_name = %detection.rule_name,
                        attack_type = %detection.attack_type,
                        location = %detection.location,
                        matched = %detection.matched_value,
                        "WAF detection in response body"
                    );
                }

                let rule_ids: Vec<String> =
                    detections.iter().map(|d| d.rule_id.to_string()).collect();

                info!(
                    detections = detections.len(),
                    first_rule = detections.first().map(|d| d.rule_id).unwrap_or(0),
                    "WAF detection in response (logged)"
                );

                let response = AgentResponse::default_allow()
                    .add_response_header(HeaderOp::Set {
                        name: "X-WAF-Response-Detected".to_string(),
                        value: rule_ids.join(","),
                    })
                    .with_audit(AuditMetadata {
                        tags: vec![
                            "waf".to_string(),
                            "detected".to_string(),
                            "response_body".to_string(),
                        ],
                        rule_ids,
                        ..Default::default()
                    });
                return if body_data.over_limit {
                    tag_body_too_large(response, "response_body")
                } else {
                    response
                };
            }

            if body_data.over_limit {
                return tag_body_too_large(AgentResponse::default_allow(), "response_body");
            }
        }

        AgentResponse::default_allow()
    }

    /// Handle WebSocket frame inspection
    ///
    /// Inspects WebSocket frames for attacks. Supports both single frames
    /// and fragmented messages (accumulated until FIN bit is set).
    async fn on_websocket_frame(&self, event: WebSocketFrameEvent) -> AgentResponse {
        let engine = self.engine.read().await;

        // Skip if WebSocket inspection is disabled
        if !engine.config.websocket.enabled {
            return AgentResponse::websocket_allow();
        }

        // Skip control frames (ping, pong, close) - they don't carry attack payloads
        let opcode = event.opcode.to_lowercase();
        if opcode == "ping" || opcode == "pong" || opcode == "close" {
            debug!(
                correlation_id = %event.correlation_id,
                opcode = %event.opcode,
                "Skipping control frame"
            );
            return AgentResponse::websocket_allow();
        }

        // Check frame type inspection settings
        let is_text = opcode == "text" || opcode == "continuation";
        let is_binary = opcode == "binary";

        if is_text && !engine.config.websocket.inspect_text_frames {
            return AgentResponse::websocket_allow();
        }
        if is_binary && !engine.config.websocket.inspect_binary_frames {
            return AgentResponse::websocket_allow();
        }

        // Decode base64 frame data
        let frame_data = match base64::engine::general_purpose::STANDARD.decode(&event.data) {
            Ok(data) => data,
            Err(e) => {
                warn!(
                    correlation_id = %event.correlation_id,
                    error = %e,
                    "Failed to decode WebSocket frame data"
                );
                return AgentResponse::websocket_allow();
            }
        };

        // Check frame size limit
        if frame_data.len() > engine.config.websocket.max_frame_size {
            debug!(
                correlation_id = %event.correlation_id,
                frame_size = frame_data.len(),
                max_size = engine.config.websocket.max_frame_size,
                "WebSocket frame exceeds max size, skipping inspection"
            );
            return AgentResponse::websocket_allow();
        }

        // Handle fragmented messages
        let data_to_inspect = if engine.config.websocket.accumulate_fragments && !event.fin {
            // This is a fragment, accumulate it
            let key = WebSocketKey {
                correlation_id: event.correlation_id.clone(),
                client_to_server: event.client_to_server,
            };

            let mut pending = self.pending_websocket_messages.write().await;
            let accumulator = pending.entry(key).or_insert_with(|| {
                WebSocketMessageAccumulator::new(event.opcode.clone(), event.client_to_server)
            });

            // Check accumulated size
            if accumulator.data.len() + frame_data.len() > engine.config.websocket.max_message_size
            {
                warn!(
                    correlation_id = %event.correlation_id,
                    accumulated_size = accumulator.data.len(),
                    frame_size = frame_data.len(),
                    max_size = engine.config.websocket.max_message_size,
                    "WebSocket message exceeds max size, dropping"
                );
                pending.remove(&WebSocketKey {
                    correlation_id: event.correlation_id.clone(),
                    client_to_server: event.client_to_server,
                });

                if engine.config.websocket.block_mode {
                    return AgentResponse::websocket_close(
                        engine.config.websocket.block_close_code,
                        engine.config.websocket.block_close_reason.clone(),
                    );
                } else {
                    return AgentResponse::websocket_drop();
                }
            }

            accumulator.data.extend(&frame_data);
            accumulator.frame_count += 1;

            debug!(
                correlation_id = %event.correlation_id,
                frame_index = event.frame_index,
                accumulated_frames = accumulator.frame_count,
                accumulated_size = accumulator.data.len(),
                "Accumulated WebSocket fragment"
            );

            // Not the final frame, don't inspect yet
            return AgentResponse::websocket_allow();
        } else if engine.config.websocket.accumulate_fragments && event.fin {
            // Final frame, get accumulated data if any
            let key = WebSocketKey {
                correlation_id: event.correlation_id.clone(),
                client_to_server: event.client_to_server,
            };

            let mut pending = self.pending_websocket_messages.write().await;
            if let Some(mut accumulator) = pending.remove(&key) {
                // Add final frame data
                accumulator.data.extend(&frame_data);
                accumulator.data
            } else {
                // Single frame message (no prior fragments)
                frame_data
            }
        } else {
            // Not accumulating, inspect each frame individually
            frame_data
        };

        // Convert to string for inspection (lossy for binary)
        let payload_str = String::from_utf8_lossy(&data_to_inspect);

        // Determine location for scoring
        let direction = if event.client_to_server { "c2s" } else { "s2c" };
        let location = format!("websocket:{}:{}", direction, event.opcode);

        debug!(
            correlation_id = %event.correlation_id,
            frame_index = event.frame_index,
            direction = direction,
            opcode = %event.opcode,
            payload_size = data_to_inspect.len(),
            "Inspecting WebSocket frame"
        );

        // Run detection
        let detections = engine.check(&payload_str, &location);

        if detections.is_empty() {
            return AgentResponse::websocket_allow();
        }

        // Calculate decision using scoring
        let decision = scoring::decide(
            &detections,
            engine.rules(),
            &engine.config.scoring,
            engine.config.websocket.block_mode,
        );

        // Log detections
        for detection in &detections {
            let level = if decision.is_block() {
                "BLOCK"
            } else {
                "DETECT"
            };
            warn!(
                correlation_id = %event.correlation_id,
                rule_id = detection.rule_id,
                rule_name = %detection.rule_name,
                attack_type = %detection.attack_type,
                location = %detection.location,
                matched = %detection.matched_value,
                level = level,
                direction = direction,
                "WAF detection in WebSocket frame"
            );
        }

        if decision.is_block() {
            let rule_ids: Vec<String> = detections.iter().map(|d| d.rule_id.to_string()).collect();
            let first_rule = detections.first().map(|d| d.rule_id).unwrap_or(0);
            let attack_type = detections
                .first()
                .map(|d| d.attack_type.to_string())
                .unwrap_or_default();

            info!(
                correlation_id = %event.correlation_id,
                detections = detections.len(),
                first_rule = first_rule,
                attack_type = %attack_type,
                "WebSocket frame blocked"
            );

            // Close connection for blocked attacks
            AgentResponse::websocket_close(
                engine.config.websocket.block_close_code,
                format!(
                    "{}: rule {} ({})",
                    engine.config.websocket.block_close_reason, first_rule, attack_type
                ),
            )
            .with_audit(AuditMetadata {
                tags: vec![
                    "waf".to_string(),
                    "blocked".to_string(),
                    "websocket".to_string(),
                    direction.to_string(),
                ],
                rule_ids,
                ..Default::default()
            })
        } else {
            // Detection below threshold, allow but log
            let rule_ids: Vec<String> = detections.iter().map(|d| d.rule_id.to_string()).collect();

            AgentResponse::websocket_allow().with_audit(AuditMetadata {
                tags: vec![
                    "waf".to_string(),
                    "detected".to_string(),
                    "websocket".to_string(),
                    direction.to_string(),
                ],
                rule_ids,
                ..Default::default()
            })
        }
    }

    /// Release the state of a request that has finished.
    ///
    /// A request body, a response body, a WebSocket message or a login
    /// waiting for its response status normally gives up its entry when its
    /// last chunk, last frame or response arrives. One that never gets there
    /// (a client or upstream that goes away in the middle of a body, a
    /// WebSocket connection that closes between the fragments of a message,
    /// a login request that another agent refused, so that it has no
    /// response) would keep its entry until the agent stops, so this is
    /// where it is released. The proxy sends the
    /// event at the end of every request to each agent that took part,
    /// whatever its `events` list says (Zentinel 26.11_3 and later), and
    /// WebSocket frames carry the correlation ID of the upgrade request, so
    /// the event at the end of the connection releases its fragments too.
    async fn on_request_complete(&self, event: RequestCompleteEvent) -> AgentResponse {
        let id = &event.correlation_id;

        let request_body = self.pending_request_bodies.write().await.remove(id);
        let response_body = self.pending_response_bodies.write().await.remove(id);
        let websocket_messages = {
            let mut messages = self.pending_websocket_messages.write().await;
            let mut removed = 0;
            // Nearly every request has none; skip the key allocations then.
            if !messages.is_empty() {
                for client_to_server in [true, false] {
                    let key = WebSocketKey {
                        correlation_id: id.clone(),
                        client_to_server,
                    };
                    removed += usize::from(messages.remove(&key).is_some());
                }
            }
            removed
        };
        let login = self.pending_logins.write().await.remove(id);

        if request_body.is_some()
            || response_body.is_some()
            || websocket_messages > 0
            || login.is_some()
        {
            debug!(
                correlation_id = %id,
                request_body = request_body.is_some(),
                response_body = response_body.is_some(),
                websocket_messages = websocket_messages,
                login = login.is_some(),
                "Released state of a request that ended before it completed"
            );
        }

        AgentResponse::default_allow()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zentinel_agent_protocol::Decision;

    /// A login waits for its response and is released by it, so tracking
    /// outcomes costs memory per login in flight, not per login ever seen.
    #[tokio::test]
    async fn pending_login_is_released_by_its_response() {
        let mut config = WafConfig::default();
        config.credential_protection.enabled = true;
        let agent = WafAgent::new(config).unwrap();
        for i in 0..100 {
            let id = format!("login-{i}");
            let event = RequestHeadersEvent {
                metadata: zentinel_agent_protocol::RequestMetadata {
                    correlation_id: id.clone(),
                    request_id: id.clone(),
                    client_ip: "192.0.2.1".to_string(),
                    client_port: 1,
                    server_name: None,
                    protocol: "HTTP/1.1".to_string(),
                    tls_version: None,
                    tls_cipher: None,
                    route_id: None,
                    upstream_id: None,
                    timestamp: "2026-01-01T00:00:00Z".to_string(),
                    traceparent: None,
                },
                method: "POST".to_string(),
                uri: "/login".to_string(),
                headers: HashMap::new(),
            };
            agent.on_request_headers(event).await;
            assert_eq!(agent.pending_logins.read().await.len(), 1);
            agent
                .on_response_headers(ResponseHeadersEvent {
                    correlation_id: id,
                    status: 200,
                    headers: HashMap::new(),
                })
                .await;
            assert_eq!(agent.pending_logins.read().await.len(), 0);
        }
    }

    fn test_engine() -> WafEngine {
        let config = WafConfig {
            paranoia_level: 2,
            ..Default::default()
        };
        WafEngine::new(config).unwrap()
    }

    #[test]
    fn test_sqli_detection() {
        let engine = test_engine();

        // Should detect
        let detections = engine.check("' OR '1'='1", "query");
        assert!(!detections.is_empty());
        assert_eq!(detections[0].attack_type, AttackType::SqlInjection);
    }

    #[test]
    fn test_xss_detection() {
        let engine = test_engine();

        let detections = engine.check("<script>alert('xss')</script>", "body");
        assert!(!detections.is_empty());
        assert_eq!(detections[0].attack_type, AttackType::Xss);
    }

    #[test]
    fn test_default_config() {
        let config = WafConfig::default();
        assert_eq!(config.paranoia_level, 1);
        assert!(config.sqli_enabled);
        assert!(config.block_mode);
        assert!(config.scoring.enabled);
        assert_eq!(config.scoring.block_threshold, 25);
    }

    #[test]
    fn test_scoring_decision() {
        let config = WafConfig {
            paranoia_level: 2,
            scoring: ScoringConfig {
                enabled: true,
                block_threshold: 25,
                log_threshold: 10,
                ..Default::default()
            },
            ..Default::default()
        };
        let engine = WafEngine::new(config).unwrap();

        // Single low-score detection should not block
        let detections = engine.check("SELECT", "query"); // Might match some rules
        if !detections.is_empty() {
            let decision = scoring::decide(
                &detections,
                engine.rules(),
                &engine.config.scoring,
                engine.config.block_mode,
            );
            // The actual decision depends on rule scores
            println!("Decision: {:?}", decision.is_block());
        }
    }

    // ---- The state of a request is released when the proxy reports it complete ----

    fn metadata(correlation_id: &str) -> zentinel_agent_protocol::RequestMetadata {
        zentinel_agent_protocol::RequestMetadata {
            correlation_id: correlation_id.to_string(),
            request_id: format!("req-{correlation_id}"),
            client_ip: "192.0.2.1".to_string(),
            client_port: 40000,
            server_name: None,
            protocol: "HTTP/1.1".to_string(),
            tls_version: None,
            tls_cipher: None,
            route_id: None,
            upstream_id: None,
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            traceparent: None,
        }
    }

    fn headers_event(correlation_id: &str, method: &str, uri: &str) -> RequestHeadersEvent {
        RequestHeadersEvent {
            metadata: metadata(correlation_id),
            method: method.to_string(),
            uri: uri.to_string(),
            headers: HashMap::new(),
        }
    }

    fn request_chunk(correlation_id: &str, is_last: bool, body: &str) -> RequestBodyChunkEvent {
        RequestBodyChunkEvent {
            correlation_id: correlation_id.to_string(),
            data: base64::engine::general_purpose::STANDARD.encode(body),
            is_last,
            total_size: None,
            chunk_index: 0,
            bytes_received: body.len(),
        }
    }

    fn response_chunk(correlation_id: &str, is_last: bool, body: &str) -> ResponseBodyChunkEvent {
        ResponseBodyChunkEvent {
            correlation_id: correlation_id.to_string(),
            data: base64::engine::general_purpose::STANDARD.encode(body),
            is_last,
            total_size: None,
            chunk_index: 0,
            bytes_sent: body.len(),
        }
    }

    fn websocket_frame(
        correlation_id: &str,
        client_to_server: bool,
        fin: bool,
        text: &str,
    ) -> WebSocketFrameEvent {
        WebSocketFrameEvent {
            correlation_id: correlation_id.to_string(),
            opcode: "text".to_string(),
            data: base64::engine::general_purpose::STANDARD.encode(text),
            client_to_server,
            frame_index: 0,
            fin,
            route_id: None,
            client_ip: "192.0.2.1".to_string(),
        }
    }

    fn complete_event(correlation_id: &str) -> RequestCompleteEvent {
        RequestCompleteEvent {
            correlation_id: correlation_id.to_string(),
            status: 200,
            duration_ms: 5,
            request_body_size: 0,
            response_body_size: 0,
            upstream_attempts: 1,
            upstream: None,
            from_cache: false,
            error: None,
        }
    }

    /// An agent with every feature that keeps state on: response bodies,
    /// WebSocket frames and credential protection.
    fn agent_that_keeps_state() -> WafAgent {
        let mut config = WafConfig {
            response_inspection_enabled: true,
            ..Default::default()
        };
        config.websocket.enabled = true;
        config.credential_protection.enabled = true;
        WafAgent::new(config).unwrap()
    }

    /// How many entries the agent holds, per map.
    #[derive(Debug, PartialEq, Eq)]
    struct Held {
        request_bodies: usize,
        response_bodies: usize,
        websocket_messages: usize,
        logins: usize,
    }

    const NOTHING_HELD: Held = Held {
        request_bodies: 0,
        response_bodies: 0,
        websocket_messages: 0,
        logins: 0,
    };

    async fn held(agent: &WafAgent) -> Held {
        Held {
            request_bodies: agent.pending_request_bodies.read().await.len(),
            response_bodies: agent.pending_response_bodies.read().await.len(),
            websocket_messages: agent.pending_websocket_messages.read().await.len(),
            logins: agent.pending_logins.read().await.len(),
        }
    }

    /// Leaves one entry of every kind for the request, as a request does
    /// that is still in the middle of its bodies and its WebSocket messages:
    /// a login waiting for its response, half a request body, half a
    /// response body, and half a message in each direction.
    async fn leave_one_of_each(agent: &WafAgent, id: &str) {
        agent
            .on_request_headers(headers_event(id, "POST", "/login"))
            .await;
        agent
            .on_request_body_chunk(request_chunk(id, false, "first half of a body"))
            .await;
        agent
            .on_response_body_chunk(response_chunk(id, false, "first half of a body"))
            .await;
        agent
            .on_websocket_frame(websocket_frame(id, true, false, "first half of a message"))
            .await;
        agent
            .on_websocket_frame(websocket_frame(id, false, false, "first half of a message"))
            .await;
    }

    const ONE_OF_EACH: Held = Held {
        request_bodies: 1,
        response_bodies: 1,
        websocket_messages: 2,
        logins: 1,
    };

    /// A client that goes away in the middle of its body never sends the
    /// last chunk.
    #[tokio::test]
    async fn request_cut_off_mid_body_is_released_on_complete() {
        let agent = agent_that_keeps_state();

        agent
            .on_request_headers(headers_event("cut-off", "POST", "/upload"))
            .await;
        agent
            .on_request_body_chunk(request_chunk("cut-off", false, "first half of a body"))
            .await;
        assert_eq!(held(&agent).await.request_bodies, 1);

        let response = agent.on_request_complete(complete_event("cut-off")).await;
        assert!(matches!(response.decision, Decision::Allow));
        assert_eq!(held(&agent).await, NOTHING_HELD);
    }

    /// The same, with streaming inspection on, which keeps another kind of
    /// state in the same map.
    #[tokio::test]
    async fn streaming_request_cut_off_mid_body_is_released_on_complete() {
        let mut config = WafConfig::default();
        config.streaming.enabled = true;
        let agent = WafAgent::new(config).unwrap();

        agent
            .on_request_body_chunk(request_chunk("cut-off", false, "first half of a body"))
            .await;
        assert_eq!(held(&agent).await.request_bodies, 1);

        agent.on_request_complete(complete_event("cut-off")).await;
        assert_eq!(held(&agent).await, NOTHING_HELD);
    }

    /// An upstream that goes away in the middle of its response, or a client
    /// that does, never gets the last response chunk to the agent.
    #[tokio::test]
    async fn response_cut_off_mid_body_is_released_on_complete() {
        let agent = agent_that_keeps_state();

        agent
            .on_response_body_chunk(response_chunk("cut-off", false, "first half of a body"))
            .await;
        assert_eq!(held(&agent).await.response_bodies, 1);

        let response = agent.on_request_complete(complete_event("cut-off")).await;
        assert!(matches!(response.decision, Decision::Allow));
        assert_eq!(held(&agent).await, NOTHING_HELD);
    }

    /// A WebSocket connection keeps its correlation ID for its whole life
    /// and the proxy reports it complete when the connection closes, so a
    /// message cut off by the close is released then.
    #[tokio::test]
    async fn websocket_fragments_are_released_on_complete() {
        let agent = agent_that_keeps_state();

        agent
            .on_websocket_frame(websocket_frame("socket", true, false, "first half"))
            .await;
        agent
            .on_websocket_frame(websocket_frame("socket", false, false, "first half"))
            .await;
        agent
            .on_websocket_frame(websocket_frame("other-socket", true, false, "first half"))
            .await;
        assert_eq!(held(&agent).await.websocket_messages, 3);

        agent.on_request_complete(complete_event("socket")).await;
        assert_eq!(held(&agent).await.websocket_messages, 1);

        agent
            .on_request_complete(complete_event("other-socket"))
            .await;
        assert_eq!(held(&agent).await, NOTHING_HELD);
    }

    /// A login waits for its response status. When the response never comes
    /// (another agent refused the request, or the client left), the request
    /// complete event releases it.
    #[tokio::test]
    async fn login_without_a_response_is_released_on_complete() {
        let agent = agent_that_keeps_state();

        agent
            .on_request_headers(headers_event("login", "POST", "/login"))
            .await;
        assert_eq!(held(&agent).await.logins, 1);

        agent.on_request_complete(complete_event("login")).await;
        assert_eq!(held(&agent).await, NOTHING_HELD);
    }

    /// Every kind of entry of the request goes, and the entries of other
    /// requests stay.
    #[tokio::test]
    async fn complete_releases_every_entry_of_its_request_and_no_other() {
        let agent = agent_that_keeps_state();
        leave_one_of_each(&agent, "done").await;
        leave_one_of_each(&agent, "still-running").await;
        assert_eq!(
            held(&agent).await,
            Held {
                request_bodies: 2,
                response_bodies: 2,
                websocket_messages: 4,
                logins: 2,
            }
        );

        agent.on_request_complete(complete_event("done")).await;
        assert_eq!(held(&agent).await, ONE_OF_EACH);
        assert!(agent
            .pending_request_bodies
            .read()
            .await
            .contains_key("still-running"));
        assert!(agent
            .pending_response_bodies
            .read()
            .await
            .contains_key("still-running"));
        assert!(agent
            .pending_logins
            .read()
            .await
            .contains_key("still-running"));

        agent
            .on_request_complete(complete_event("still-running"))
            .await;
        assert_eq!(held(&agent).await, NOTHING_HELD);
    }

    /// A request whose bodies and response arrived whole has given up its
    /// entries already, so the event that follows has nothing to remove and
    /// changes no count.
    #[tokio::test]
    async fn complete_after_the_last_chunk_changes_nothing() {
        let agent = agent_that_keeps_state();

        agent
            .on_request_headers(headers_event("whole", "POST", "/login"))
            .await;
        agent
            .on_request_body_chunk(request_chunk("whole", true, "name=alice"))
            .await;
        agent
            .on_response_body_chunk(response_chunk("whole", true, "welcome"))
            .await;
        agent
            .on_response_headers(ResponseHeadersEvent {
                correlation_id: "whole".to_string(),
                status: 200,
                headers: HashMap::new(),
            })
            .await;
        agent
            .on_websocket_frame(websocket_frame("whole", true, true, "a whole message"))
            .await;
        assert_eq!(held(&agent).await, NOTHING_HELD);
        let requests = agent.metrics.requests_total.load(Ordering::Relaxed);
        let blocks = agent.metrics.blocks_total.load(Ordering::Relaxed);

        let response = agent.on_request_complete(complete_event("whole")).await;
        assert!(matches!(response.decision, Decision::Allow));
        assert_eq!(held(&agent).await, NOTHING_HELD);
        assert_eq!(
            agent.metrics.requests_total.load(Ordering::Relaxed),
            requests
        );
        assert_eq!(agent.metrics.blocks_total.load(Ordering::Relaxed), blocks);
    }

    /// The proxy sends the event to every agent of the route, including for
    /// a request this agent never saw; a second event for the same request
    /// comes to the same. Neither touches other requests.
    #[tokio::test]
    async fn complete_for_an_unknown_request_changes_nothing() {
        let agent = agent_that_keeps_state();

        let response = agent.on_request_complete(complete_event("unknown")).await;
        assert!(matches!(response.decision, Decision::Allow));
        assert_eq!(held(&agent).await, NOTHING_HELD);

        leave_one_of_each(&agent, "other").await;
        agent.on_request_complete(complete_event("unknown")).await;
        assert_eq!(held(&agent).await, ONE_OF_EACH);

        agent.on_request_complete(complete_event("other")).await;
        agent.on_request_complete(complete_event("other")).await;
        assert_eq!(held(&agent).await, NOTHING_HELD);
    }

    /// A correlation ID that comes back after the request completed is a new
    /// request: it starts from an empty buffer, not from what the first one
    /// left.
    #[tokio::test]
    async fn correlation_id_starts_empty_after_complete() {
        let agent = agent_that_keeps_state();
        let refused = "<script>alert(document.cookie)</script>";

        // Control: this text, sent whole, is refused.
        let response = agent
            .on_request_body_chunk(request_chunk("control", true, refused))
            .await;
        assert!(matches!(response.decision, Decision::Block { .. }));

        // The first request is cut off after that text.
        agent
            .on_request_body_chunk(request_chunk("again", false, refused))
            .await;
        agent.on_request_complete(complete_event("again")).await;

        // The second request is a harmless body under the same ID.
        let response = agent
            .on_request_body_chunk(request_chunk("again", true, "name=alice"))
            .await;
        assert!(matches!(response.decision, Decision::Allow));
        assert_eq!(held(&agent).await, NOTHING_HELD);
    }

    // ---- Bodies over max-body-size ----

    fn agent_with_max_body_size(max_body_size: usize) -> WafAgent {
        WafAgent::new(WafConfig {
            max_body_size,
            response_inspection_enabled: true,
            ..Default::default()
        })
        .unwrap()
    }

    fn is_tagged_too_large(response: &AgentResponse) -> bool {
        let tagged = response.audit.tags.iter().any(|t| t == "body-too-large");
        let reasons = response
            .audit
            .reason_codes
            .iter()
            .filter(|r| *r == "BODY_TOO_LARGE")
            .count();
        assert_eq!(reasons, usize::from(tagged), "{:?}", response.audit);
        tagged
    }

    const SQLI: &str = "id=1' OR '1'='1' UNION SELECT password FROM users--";

    #[tokio::test]
    async fn body_over_the_limit_in_one_chunk_is_allowed_and_tagged() {
        let agent = agent_with_max_body_size(100);
        let large = "x".repeat(101);

        let response = agent
            .on_request_body_chunk(request_chunk("one", true, &large))
            .await;
        assert!(matches!(response.decision, Decision::Allow));
        assert!(is_tagged_too_large(&response));
        assert_eq!(response.audit.tags, vec!["waf", "body", "body-too-large"]);

        let response = agent
            .on_response_body_chunk(response_chunk("one", true, &large))
            .await;
        assert!(matches!(response.decision, Decision::Allow));
        assert!(is_tagged_too_large(&response));
        assert_eq!(held(&agent).await, NOTHING_HELD);
    }

    #[tokio::test]
    async fn body_of_exactly_the_limit_is_inspected_and_not_tagged() {
        let agent = agent_with_max_body_size(SQLI.len());
        let response = agent
            .on_request_body_chunk(request_chunk("exact", true, SQLI))
            .await;
        assert!(matches!(response.decision, Decision::Block { .. }));
        assert!(!is_tagged_too_large(&response));
    }

    /// The chunk that goes over the limit and the last one are tagged, so the
    /// request says so whether or not its last chunk arrives.
    #[tokio::test]
    async fn chunked_body_over_the_limit_stays_marked_to_its_end() {
        let agent = agent_with_max_body_size(100);
        let part = "x".repeat(60);

        for (is_last, tagged) in [(false, false), (false, true), (false, false), (true, true)] {
            let response = agent
                .on_request_body_chunk(request_chunk("chunked", is_last, &part))
                .await;
            assert!(matches!(response.decision, Decision::Allow));
            assert_eq!(is_tagged_too_large(&response), tagged);
        }
        assert_eq!(held(&agent).await, NOTHING_HELD);

        // The mark ends with the request.
        let response = agent
            .on_request_body_chunk(request_chunk("chunked", true, "a=b"))
            .await;
        assert!(!is_tagged_too_large(&response));
    }

    /// The part after the limit is inspected as before: a body does not
    /// escape a rule because it is marked.
    #[tokio::test]
    async fn rest_of_a_body_over_the_limit_is_still_inspected() {
        let agent = agent_with_max_body_size(100);
        let large = "x".repeat(101);

        agent
            .on_request_body_chunk(request_chunk("tail", false, &large))
            .await;
        let response = agent
            .on_request_body_chunk(request_chunk("tail", true, SQLI))
            .await;
        assert!(matches!(response.decision, Decision::Block { .. }));
        assert!(is_tagged_too_large(&response));
        assert!(response.audit.tags.iter().any(|t| t == "blocked"));

        agent
            .on_response_body_chunk(response_chunk("tail", false, &large))
            .await;
        let response = agent
            .on_response_body_chunk(response_chunk(
                "tail",
                true,
                "<script>alert('reflected')</script>",
            ))
            .await;
        assert!(is_tagged_too_large(&response));
        assert!(response.audit.tags.iter().any(|t| t == "detected"));
        assert_eq!(held(&agent).await, NOTHING_HELD);
    }

    /// A request cut off after its body went over leaves nothing behind.
    #[tokio::test]
    async fn mark_of_a_body_cut_off_is_released_on_complete() {
        let agent = agent_with_max_body_size(100);
        agent
            .on_request_body_chunk(request_chunk("cut", false, &"x".repeat(101)))
            .await;
        assert_eq!(held(&agent).await.request_bodies, 1);
        agent.on_request_complete(complete_event("cut")).await;
        assert_eq!(held(&agent).await, NOTHING_HELD);
    }
}
