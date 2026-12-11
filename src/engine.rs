//! WAF Engine
//!
//! The core detection engine that evaluates rules against incoming requests.
//! Uses automata-based multi-pattern matching for efficient rule evaluation,
//! with optional ML-based detection for catching attack variations.

use anyhow::Result;
use std::borrow::Cow;
use std::collections::HashMap;
use std::sync::RwLock;
use tracing::{debug, info};

#[cfg(feature = "schema-validation")]
use crate::api::schema::{
    EnforcementConfig, EnforcementMode, RequestContext as SchemaRequestContext, SchemaSource,
    SchemaValidatorManager,
};
use crate::api::{ApiSecurityConfig as ApiConfig, ApiSecurityInspector, GraphQLConfig, JwtConfig};
use crate::automata::AutomataEngine;
use crate::bot::{BotConfig, BotDetector};
#[cfg(feature = "schema-validation")]
use crate::config::SchemaEnforcementMode;
use crate::config::WafConfig;
use crate::credential::{CredentialConfig, CredentialProtection};
use crate::detection::Detection;
use crate::ml::{AttackClassifier, FingerprintBaseline, PayloadSimilarity, RequestFingerprint};
use crate::rules::{self, AttackType, Rule};
use crate::sensitive::{SensitiveDataConfig, SensitiveDataDetector};

/// WAF engine - the core detection component
pub struct WafEngine {
    /// Active rules (filtered by config)
    rules: Vec<Rule>,
    /// Automata engine for efficient multi-pattern matching
    automata: AutomataEngine,
    /// Current configuration
    pub config: WafConfig,
    /// ML attack classifier (optional)
    classifier: Option<AttackClassifier>,
    /// Payload similarity detector (optional)
    similarity: Option<PayloadSimilarity>,
    /// Request fingerprint baseline (for learning)
    fingerprint_baseline: RwLock<FingerprintBaseline>,
    /// API security inspector (GraphQL, JSON, JWT)
    api_inspector: ApiSecurityInspector,
    /// Bot detector
    bot_detector: RwLock<BotDetector>,
    /// Credential stuffing protection
    credential_protection: RwLock<CredentialProtection>,
    /// Sensitive data detector
    sensitive_detector: SensitiveDataDetector,
    /// Schema validator (OpenAPI/GraphQL)
    #[cfg(feature = "schema-validation")]
    schema_validator: SchemaValidatorManager,
}

impl WafEngine {
    /// Create a new WAF engine with the given configuration
    pub fn new(config: WafConfig) -> Result<Self> {
        // Load all rules based on category settings and paranoia level
        let all_rules = rules::load_rules(&config)?;

        // Apply rule management filters
        let rules = rules::filter_rules(
            &all_rules,
            config.rules.enabled.as_deref(),
            &config.rules.disabled,
        );

        // Compile automata engine for efficient multi-pattern matching
        let automata = AutomataEngine::compile(&rules, config.paranoia_level)?;

        // Initialize ML components if enabled
        let classifier = if config.ml.classifier_enabled {
            info!("ML attack classifier enabled");
            Some(AttackClassifier::new())
        } else {
            None
        };

        let similarity = if config.ml.similarity_enabled {
            info!("Payload similarity detection enabled");
            Some(PayloadSimilarity::new())
        } else {
            None
        };

        // Initialize API security inspector
        let api_inspector = ApiSecurityInspector::new(ApiConfig {
            graphql_enabled: config.api_security.graphql_enabled,
            json_enabled: config.api_security.json_enabled,
            jwt_enabled: config.api_security.jwt_enabled,
            graphql: GraphQLConfig {
                block_introspection: config.api_security.block_introspection,
                max_depth: config.api_security.graphql_max_depth,
                ..Default::default()
            },
            jwt: JwtConfig {
                block_none_algorithm: config.api_security.jwt_block_none,
                ..Default::default()
            },
        });

        // Initialize bot detector
        let bot_detector = BotDetector::new(BotConfig {
            signature_detection: config.bot_detection.enabled,
            timing_detection: config.bot_detection.timing_detection,
            header_anomaly_detection: config.bot_detection.header_anomaly_detection,
            allow_good_bots: config.bot_detection.allow_good_bots,
            min_request_interval_ms: config.bot_detection.min_request_interval_ms,
        });

        // Initialize credential protection
        let credential_protection = CredentialProtection::new(CredentialConfig {
            velocity_detection: config.credential_protection.enabled,
            max_failures_per_ip: config.credential_protection.max_failures_per_ip,
            max_failures_per_user: config.credential_protection.max_failures_per_user,
            window_secs: config.credential_protection.window_secs,
            login_paths: config.credential_protection.login_paths.clone(),
            ..Default::default()
        });

        // Initialize sensitive data detector
        let sensitive_detector = SensitiveDataDetector::new(SensitiveDataConfig {
            credit_card_detection: config.sensitive_data.credit_card_detection,
            ssn_detection: config.sensitive_data.ssn_detection,
            api_key_detection: config.sensitive_data.api_key_detection,
            private_key_detection: config.sensitive_data.private_key_detection,
            ..Default::default()
        });

        // Initialize schema validator (v0.9.0)
        #[cfg(feature = "schema-validation")]
        let schema_validator = Self::init_schema_validator(&config)?;

        info!(
            rules_count = rules.len(),
            paranoia_level = config.paranoia_level,
            automata_groups = automata.group_count(),
            automata_enabled = automata.is_enabled(),
            ml_classifier = config.ml.classifier_enabled,
            ml_fingerprinting = config.ml.fingerprinting_enabled,
            ml_similarity = config.ml.similarity_enabled,
            api_security_graphql = config.api_security.graphql_enabled,
            api_security_jwt = config.api_security.jwt_enabled,
            bot_detection = config.bot_detection.enabled,
            credential_protection = config.credential_protection.enabled,
            sensitive_data = config.sensitive_data.enabled,
            schema_validation = config.schema_validation.enabled,
            "WAF engine initialized"
        );

        Ok(Self {
            rules,
            automata,
            config,
            classifier,
            similarity,
            fingerprint_baseline: RwLock::new(FingerprintBaseline::new()),
            api_inspector,
            bot_detector: RwLock::new(bot_detector),
            credential_protection: RwLock::new(credential_protection),
            sensitive_detector,
            #[cfg(feature = "schema-validation")]
            schema_validator,
        })
    }

    /// Takes over the runtime state `old` has built up, for every component
    /// whose settings are the same in both engines.
    ///
    /// A reconfigure builds a new engine; without this, every Configure the
    /// proxy sends (one per connection, again on every reconnect) would forget
    /// the credential-stuffing counters, bot timing history and request
    /// fingerprint baseline, and an attacker could reset them by making the
    /// proxy reconnect. A component whose settings changed starts fresh.
    pub fn carry_state_from(&mut self, old: &mut WafEngine) {
        fn same<T: serde::Serialize>(a: &T, b: &T) -> bool {
            matches!(
                (serde_json::to_value(a), serde_json::to_value(b)),
                (Ok(x), Ok(y)) if x == y
            )
        }
        fn swap<T>(new: &mut RwLock<T>, old: &mut RwLock<T>) {
            if let (Ok(n), Ok(o)) = (new.get_mut(), old.get_mut()) {
                std::mem::swap(n, o);
            }
        }
        if same(
            &self.config.credential_protection,
            &old.config.credential_protection,
        ) {
            swap(
                &mut self.credential_protection,
                &mut old.credential_protection,
            );
        }
        if same(&self.config.bot_detection, &old.config.bot_detection) {
            swap(&mut self.bot_detector, &mut old.bot_detector);
        }
        if same(&self.config.ml, &old.config.ml) {
            swap(
                &mut self.fingerprint_baseline,
                &mut old.fingerprint_baseline,
            );
        }
    }

    /// Number of IPs and usernames credential protection is tracking.
    pub fn credential_stats(&self) -> Option<crate::credential::CredentialStats> {
        self.credential_protection.read().ok().map(|p| p.stats())
    }

    /// Get all active rules
    pub fn rules(&self) -> &[Rule] {
        &self.rules
    }

    /// Get the number of active rules
    pub fn rule_count(&self) -> usize {
        self.rules.len()
    }

    /// Check a value against all applicable rules for a location
    ///
    /// Uses automata-based multi-pattern matching when available for O(n) input
    /// scanning instead of O(n*m) sequential rule iteration. Also runs ML-based
    /// detection if enabled.
    pub fn check(&self, value: &str, location: &str) -> Vec<Detection> {
        let mut detections = if self.automata.is_enabled() {
            self.check_with_automata(value, location)
        } else {
            self.check_sequential(value, location)
        };

        // Add ML-based detections if enabled
        detections.extend(self.check_ml(value, location));

        detections
    }

    /// Run ML-based detection on a value
    fn check_ml(&self, value: &str, location: &str) -> Vec<Detection> {
        let mut detections = Vec::new();

        // ML classifier detection
        if let Some(ref classifier) = self.classifier {
            let prediction = classifier.classify(value);

            if prediction.is_attack(self.config.ml.min_confidence) {
                if let Some(attack_type) = prediction.predicted_type {
                    let base_score =
                        (prediction.confidence * 10.0 * self.config.ml.score_weight) as u32;

                    debug!(
                        confidence = prediction.confidence,
                        attack_type = %attack_type,
                        location = location,
                        "ML classifier detection"
                    );

                    detections.push(Detection {
                        rule_id: 99000 + ml_attack_type_id(attack_type),
                        rule_name: format!("ML-{}", attack_type),
                        attack_type,
                        matched_value: truncate_value(value, 100),
                        location: location.to_string(),
                        base_score,
                        tags: vec!["ml-classifier".to_string()],
                    });
                }
            }
        }

        // Payload similarity detection
        if let Some(ref similarity) = self.similarity {
            let result = similarity.analyze(value);

            if result.is_suspicious {
                let attack_type = match result.category {
                    Some(crate::ml::similarity::PayloadCategory::SqlInjection) => {
                        AttackType::SqlInjection
                    }
                    Some(crate::ml::similarity::PayloadCategory::Xss) => AttackType::Xss,
                    Some(crate::ml::similarity::PayloadCategory::CommandInjection) => {
                        AttackType::CommandInjection
                    }
                    Some(crate::ml::similarity::PayloadCategory::PathTraversal) => {
                        AttackType::PathTraversal
                    }
                    _ => AttackType::ProtocolAttack, // Use ProtocolAttack as catch-all
                };

                let base_score = (result.max_similarity * 8.0 * self.config.ml.score_weight) as u32;

                debug!(
                    similarity = result.max_similarity,
                    attack_type = %attack_type,
                    location = location,
                    "Payload similarity detection"
                );

                detections.push(Detection {
                    rule_id: 99100 + ml_attack_type_id(attack_type),
                    rule_name: format!("ML-Similarity-{}", attack_type),
                    attack_type,
                    matched_value: truncate_value(value, 100),
                    location: location.to_string(),
                    base_score,
                    tags: vec!["ml-similarity".to_string()],
                });
            }
        }

        detections
    }

    /// Check using automata-based multi-pattern matching (optimized path)
    fn check_with_automata(&self, value: &str, location: &str) -> Vec<Detection> {
        let matches = self
            .automata
            .find_all(value, location, self.config.paranoia_level);

        matches
            .into_iter()
            .filter_map(|m| {
                // Get rule metadata from automata engine
                let metadata = self.automata.get_rule_metadata(m.rule_id)?;

                // Extract matched text from input
                let matched_value = value
                    .get(m.start..m.end)
                    .map(|s| s.to_string())
                    .unwrap_or_default();

                Some(Detection {
                    rule_id: m.rule_id,
                    rule_name: metadata.name.clone(),
                    attack_type: metadata.attack_type,
                    matched_value,
                    location: location.to_string(),
                    base_score: metadata.base_score,
                    tags: metadata.tags.clone(),
                })
            })
            .collect()
    }

    /// Check using sequential rule iteration (fallback path)
    fn check_sequential(&self, value: &str, location: &str) -> Vec<Detection> {
        let mut detections = Vec::new();

        for rule in &self.rules {
            // Check if rule applies to this location
            if !rule.applies_to(location) {
                continue;
            }

            if rule.pattern.is_match(value) {
                let matched = rule
                    .pattern
                    .find(value)
                    .map(|m| m.as_str().to_string())
                    .unwrap_or_default();

                detections.push(Detection {
                    rule_id: rule.id,
                    rule_name: rule.name.clone(),
                    attack_type: rule.attack_type,
                    matched_value: matched,
                    location: location.to_string(),
                    base_score: rule.base_score,
                    tags: rule.tags.clone(),
                });
            }
        }

        detections
    }

    /// Check entire request (path, query, headers)
    pub fn check_request(
        &self,
        path: &str,
        query: Option<&str>,
        headers: &HashMap<String, Vec<String>>,
    ) -> Vec<Detection> {
        let mut all_detections = Vec::new();

        // The proxy hands the agent the URI exactly as the client sent it, so
        // the path and query are still percent-encoded. Rules are written
        // against decoded text (`\bUNION\b.*\bSELECT\b` cannot match
        // `1%20UNION%20SELECT`), so each value is checked raw (for the rules
        // that look for encoding tricks) and decoded, and a rule that matches
        // both forms is counted once.
        self.check_raw_and_decoded(path, "path", false, &mut all_detections);

        // Check query string; `+` means a space in a query string.
        if let Some(q) = query {
            self.check_raw_and_decoded(q, "query", true, &mut all_detections);
        }

        // Header values are often percent-encoded too (a cookie, a Referer).
        // `+` is left as it is, as in the path: outside a query it is not a
        // space, and it is common in tokens such as base64.
        for (name, values) in headers {
            let location = format!("header:{}", name);
            for value in values {
                self.check_raw_and_decoded(value, &location, false, &mut all_detections);
            }
        }

        all_detections
    }

    /// Check a request body as sent and, if it differs, URL-decoded.
    ///
    /// A form body (`application/x-www-form-urlencoded`) is encoded like a
    /// query string, so it is decoded the same way, with `+` as a space. This
    /// is done for every body: a body event does not carry the request's
    /// `Content-Type`. The decoded form only adds matches, since the body is
    /// also checked as sent. A rule that matches both forms is counted once.
    pub fn check_body(&self, body: &str) -> Vec<Detection> {
        let mut detections = Vec::new();
        self.check_raw_and_decoded(body, "body", true, &mut detections);
        detections
    }

    /// Check `value` as sent and, if it differs, its URL-decoded form.
    fn check_raw_and_decoded(
        &self,
        value: &str,
        location: &str,
        plus_is_space: bool,
        out: &mut Vec<Detection>,
    ) {
        let raw = self.check(value, location);
        let Cow::Owned(decoded) = url_decode_fully(value, plus_is_space) else {
            out.extend(raw);
            return;
        };
        let mut seen: std::collections::HashSet<u32> = raw.iter().map(|d| d.rule_id).collect();
        out.extend(raw);
        for d in self.check(&decoded, location) {
            if seen.insert(d.rule_id) {
                out.push(d);
            }
        }
    }

    /// Check if path should be excluded from inspection
    pub fn is_excluded(&self, path: &str) -> bool {
        self.config
            .exclude_paths
            .iter()
            .any(|p| path.starts_with(p))
    }

    /// Get rule by ID
    pub fn get_rule(&self, id: u32) -> Option<&Rule> {
        self.rules.iter().find(|r| r.id == id)
    }

    /// Check if an exclusion applies to the current request context
    pub fn check_exclusion(
        &self,
        rule_id: u32,
        path: &str,
        _source_ip: Option<&str>,
        _method: Option<&str>,
        _headers: Option<&HashMap<String, Vec<String>>>,
    ) -> bool {
        let rule = match self.get_rule(rule_id) {
            Some(r) => r,
            None => return false,
        };

        for exclusion in &self.config.rules.exclusions {
            // Check if exclusion applies to this rule
            let rule_matches = exclusion
                .rules
                .iter()
                .any(|s| s.matches(rule_id, &rule.tags));

            if !rule_matches {
                continue;
            }

            // Check path condition
            if let Some(paths) = &exclusion.conditions.paths {
                if paths.iter().any(|p| path.starts_with(p)) {
                    debug!(rule_id = rule_id, path = path, "Rule excluded by path");
                    return true;
                }
            }

            // Additional conditions (IP, method, headers) can be added here
        }

        false
    }

    /// Analyze request fingerprint for anomalies
    ///
    /// Returns anomaly detections if fingerprinting is enabled and the request
    /// deviates significantly from learned baselines.
    pub fn check_fingerprint(
        &self,
        path: &str,
        query: Option<&str>,
        headers: &HashMap<String, Vec<String>>,
        body_size: Option<usize>,
        method: &str,
    ) -> Vec<Detection> {
        if !self.config.ml.fingerprinting_enabled {
            return Vec::new();
        }

        let fingerprint = RequestFingerprint::from_request(method, path, query, headers, body_size);

        // Get anomaly score from baseline
        let result = self
            .fingerprint_baseline
            .read()
            .map(|baseline| baseline.anomaly_score(path, &fingerprint))
            .ok();

        let mut detections = Vec::new();

        if let Some(result) = result {
            if result.is_anomalous(self.config.ml.anomaly_threshold) {
                let base_score = (result.score * 5.0 * self.config.ml.score_weight) as u32;

                debug!(
                    anomaly_score = result.score,
                    factors = ?result.factors,
                    path = path,
                    "Request fingerprint anomaly detected"
                );

                detections.push(Detection {
                    rule_id: 99200,
                    rule_name: "ML-Fingerprint-Anomaly".to_string(),
                    attack_type: AttackType::ProtocolAttack, // Use ProtocolAttack for anomalies
                    matched_value: format!("anomaly_score={:.2}", result.score),
                    location: "request".to_string(),
                    base_score,
                    tags: vec!["ml-fingerprint".to_string()],
                });
            }
        }

        // Learn from this request (update baseline)
        if let Ok(mut baseline) = self.fingerprint_baseline.write() {
            baseline.learn(path, &fingerprint);
        }

        detections
    }

    /// Check request for API security issues (GraphQL, JSON, JWT)
    pub fn check_api(
        &self,
        path: &str,
        content_type: Option<&str>,
        body: Option<&str>,
        auth_header: Option<&str>,
    ) -> Vec<Detection> {
        self.api_inspector
            .inspect(path, content_type, body, auth_header)
    }

    /// Check request for bot characteristics
    ///
    /// Returns detections if bot-like behavior is detected.
    pub fn check_bot(
        &self,
        user_agent: Option<&str>,
        headers: &HashMap<String, Vec<String>>,
        source_ip: Option<&str>,
        tls_fingerprint: Option<&str>,
    ) -> Vec<Detection> {
        if !self.config.bot_detection.enabled {
            return Vec::new();
        }

        let mut bot_detector = match self.bot_detector.write() {
            Ok(detector) => detector,
            Err(_) => return Vec::new(),
        };

        let (classification, detections) =
            bot_detector.analyze(user_agent, headers, source_ip, tls_fingerprint);

        if classification.is_bad_bot() {
            debug!(
                confidence = classification.bad_bot_confidence(),
                user_agent = user_agent,
                source_ip = source_ip,
                "Bad bot detected"
            );
        }

        detections
    }

    /// Check for credential stuffing attacks on login endpoints
    ///
    /// Call this method when a login attempt is made.
    /// Returns true if the request should be blocked.
    pub fn check_credential_attempt(
        &self,
        path: &str,
        ip: &str,
        username: &str,
        success: bool,
    ) -> (bool, Vec<Detection>) {
        if !self.config.credential_protection.enabled {
            return (false, Vec::new());
        }

        let mut protection = match self.credential_protection.write() {
            Ok(p) => p,
            Err(_) => return (false, Vec::new()),
        };

        // Check if this is a login path
        if !protection.is_login_path(path) {
            return (false, Vec::new());
        }

        let (decision, detections) = protection.check_attempt(ip, username, success);

        if decision.is_blocked() {
            debug!(
                ip = ip,
                username_masked = %username.chars().take(2).collect::<String>(),
                decision = ?decision,
                "Credential protection triggered"
            );
        }

        (decision.is_blocked(), detections)
    }

    /// Whether a request is a login attempt that credential protection
    /// tracks: protection is enabled, the method is a login method and the
    /// path is a login path.
    pub fn is_login_request(&self, method: &str, path: &str) -> bool {
        let config = &self.config.credential_protection;
        if !config.enabled
            || !config
                .login_methods
                .iter()
                .any(|m| m.eq_ignore_ascii_case(method))
        {
            return false;
        }
        self.credential_protection
            .read()
            .map(|p| p.is_login_path(path))
            .unwrap_or(false)
    }

    /// Before a login attempt reaches the application: the detections that
    /// refuse it (the client or the account has no failures left in the
    /// window), or an empty list to let it through. Records nothing.
    pub fn credential_precheck(&self, ip: &str, username: Option<&str>) -> Vec<Detection> {
        if !self.config.credential_protection.enabled {
            return Vec::new();
        }
        match self.credential_protection.read() {
            Ok(protection) => protection.precheck(ip, username).1,
            Err(_) => Vec::new(),
        }
    }

    /// After a login attempt: record its outcome from the response status.
    /// Returns any detections the attempt triggered (for logging).
    pub fn record_credential_outcome(
        &self,
        ip: &str,
        username: Option<&str>,
        status: u16,
    ) -> Vec<Detection> {
        let config = &self.config.credential_protection;
        if !config.enabled {
            return Vec::new();
        }
        let success = !config.failure_statuses.contains(&status);
        match self.credential_protection.write() {
            Ok(mut protection) => protection.record_attempt(ip, username, success).1,
            Err(_) => Vec::new(),
        }
    }

    /// The username a login body names: the first of the configured
    /// `username-fields` found as a top-level JSON string or a form field.
    pub fn login_username(&self, body: &[u8]) -> Option<String> {
        crate::credential::extract_username(
            body,
            &self.config.credential_protection.username_fields,
        )
    }

    /// Check response body for sensitive data leakage
    pub fn check_sensitive_data(&self, response_body: &str) -> Vec<Detection> {
        if !self.config.sensitive_data.enabled {
            return Vec::new();
        }

        let detections = self.sensitive_detector.scan(response_body);

        if !detections.is_empty() {
            debug!(
                detection_count = detections.len(),
                "Sensitive data detected in response"
            );
        }

        detections
    }

    /// Initialize schema validator from configuration
    #[cfg(feature = "schema-validation")]
    fn init_schema_validator(config: &WafConfig) -> Result<SchemaValidatorManager> {
        let mut manager = SchemaValidatorManager::new();

        if !config.schema_validation.enabled {
            return Ok(manager);
        }

        // Convert enforcement config
        let enforcement = EnforcementConfig {
            default_mode: match config.schema_validation.openapi.enforcement.default_mode {
                SchemaEnforcementMode::Block => EnforcementMode::Block,
                SchemaEnforcementMode::Warn => EnforcementMode::Warn,
                SchemaEnforcementMode::Ignore => EnforcementMode::Ignore,
            },
            overrides: config
                .schema_validation
                .openapi
                .enforcement
                .overrides
                .iter()
                .map(|(k, v)| {
                    (
                        k.clone(),
                        match v {
                            SchemaEnforcementMode::Block => EnforcementMode::Block,
                            SchemaEnforcementMode::Warn => EnforcementMode::Warn,
                            SchemaEnforcementMode::Ignore => EnforcementMode::Ignore,
                        },
                    )
                })
                .collect(),
        };

        manager = manager.with_enforcement(enforcement);

        // Load OpenAPI schema if configured
        if config.schema_validation.openapi.enabled {
            if let Some(ref source_str) = config.schema_validation.openapi.schema_source {
                let source = SchemaSource::parse(source_str);
                match manager.load_openapi(source) {
                    Ok(()) => info!(source = source_str, "OpenAPI schema loaded"),
                    Err(e) => {
                        tracing::warn!(source = source_str, error = %e, "Failed to load OpenAPI schema");
                    }
                }
            }
        }

        // Load GraphQL schema if configured
        if config.schema_validation.graphql.enabled {
            if let Some(ref source_str) = config.schema_validation.graphql.schema_source {
                let source = SchemaSource::parse(source_str);
                match manager.load_graphql(source) {
                    Ok(()) => info!(source = source_str, "GraphQL schema loaded"),
                    Err(e) => {
                        tracing::warn!(source = source_str, error = %e, "Failed to load GraphQL schema");
                    }
                }
            }
        }

        Ok(manager)
    }

    /// Check request against loaded schemas (OpenAPI/GraphQL)
    ///
    /// Returns detections for schema violations.
    #[cfg(feature = "schema-validation")]
    pub fn check_schema(
        &self,
        method: &str,
        path: &str,
        query_params: &HashMap<String, Vec<String>>,
        headers: &HashMap<String, Vec<String>>,
        content_type: Option<&str>,
        body: Option<&str>,
    ) -> Vec<Detection> {
        if !self.config.schema_validation.enabled {
            return Vec::new();
        }

        let ctx = SchemaRequestContext {
            method,
            path,
            query_params,
            headers,
            content_type,
            body,
        };

        let detections = self.schema_validator.validate_request(&ctx);

        if !detections.is_empty() {
            debug!(
                detection_count = detections.len(),
                path = path,
                "Schema validation violations detected"
            );
        }

        detections
    }

    /// Check if schema validation is enabled and ready
    #[cfg(feature = "schema-validation")]
    pub fn schema_validation_ready(&self) -> bool {
        self.config.schema_validation.enabled && self.schema_validator.is_ready()
    }

    /// Check if schema validation is enabled and ready (stub for non-feature builds)
    #[cfg(not(feature = "schema-validation"))]
    pub fn schema_validation_ready(&self) -> bool {
        false
    }
}

/// Map attack type to numeric ID for ML rule IDs
fn ml_attack_type_id(attack_type: AttackType) -> u32 {
    match attack_type {
        AttackType::SqlInjection => 1,
        AttackType::Xss => 2,
        AttackType::CommandInjection => 3,
        AttackType::PathTraversal => 4,
        AttackType::Ssrf => 5,
        AttackType::Ssti => 6,
        AttackType::LdapInjection => 7,
        AttackType::XpathInjection => 8,
        AttackType::ProtocolAttack => 9,
        AttackType::ScannerDetection => 10,
        AttackType::RequestSmuggling => 11,
        AttackType::Deserialization => 12,
        AttackType::DataLeakage => 13,
        AttackType::Reconnaissance => 14,
        AttackType::RemoteCodeExecution => 15,
        AttackType::SupplyChain => 16,
    }
}

/// Truncate a value for storage in detection
fn truncate_value(value: &str, max_len: usize) -> String {
    if value.len() <= max_len {
        value.to_string()
    } else {
        format!("{}...", &value[..max_len])
    }
}

/// Percent-decode `input` once, treating `+` as a space when `plus_is_space`.
///
/// Malformed escapes are kept as they are, and bytes that do not form UTF-8
/// are replaced, so the result is always something the rules can scan.
fn url_decode(input: &str, plus_is_space: bool) -> String {
    fn hex(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let b = bytes[i];
        if b == b'%' && i + 2 < bytes.len() {
            if let (Some(h), Some(l)) = (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                out.push((h << 4) | l);
                i += 3;
                continue;
            }
        }
        out.push(if plus_is_space && b == b'+' { b' ' } else { b });
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

/// Decode until the value stops changing (at most three rounds), so that
/// double-encoded payloads such as `%2527` are seen as `'`.
///
/// A value that decoding leaves as it is comes back borrowed. One with nothing
/// to decode (no `%`, and no `+` when it is a space) is not copied at all.
fn url_decode_fully(input: &str, plus_is_space: bool) -> Cow<'_, str> {
    if !input
        .bytes()
        .any(|b| b == b'%' || (plus_is_space && b == b'+'))
    {
        return Cow::Borrowed(input);
    }
    let mut current = url_decode(input, plus_is_space);
    for _ in 1..3 {
        let next = url_decode(&current, plus_is_space);
        if next == current {
            break;
        }
        current = next;
    }
    if current == input {
        Cow::Borrowed(input)
    } else {
        Cow::Owned(current)
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn test_url_decode() {
        assert_eq!(
            url_decode("1%27%20OR%20%271%27%3D%271", true),
            "1' OR '1'='1"
        );
        assert_eq!(url_decode("a+b", true), "a b");
        assert_eq!(url_decode("a+b", false), "a+b");
        assert_eq!(url_decode("100%", true), "100%");
        assert_eq!(url_decode("%zz%4", true), "%zz%4");
        assert_eq!(url_decode_fully("%2527", true), "'");
    }

    #[test]
    fn test_encoded_query_sqli_is_detected() {
        let engine = test_engine();
        let headers = HashMap::new();
        for q in [
            "id=1%27%20OR%20%271%27%3D%271",
            "id=1%20UNION%20SELECT%20username%2Cpassword%20FROM%20users",
            "id=1+UNION+SELECT+username,password+FROM+users",
        ] {
            let detections = engine.check_request("/search", Some(q), &headers);
            assert!(
                detections
                    .iter()
                    .any(|d| d.attack_type == AttackType::SqlInjection),
                "no SQLi detection for encoded query {q}"
            );
        }
        let clean = engine.check_request("/search", Some("q=hello+world"), &headers);
        assert!(
            clean.is_empty(),
            "clean query produced detections: {clean:?}"
        );
    }

    #[test]
    fn test_url_decode_fully_borrows_what_it_does_not_change() {
        assert!(matches!(url_decode_fully("plain", true), Cow::Borrowed(_)));
        assert!(matches!(url_decode_fully("a+b", false), Cow::Borrowed(_)));
        assert!(matches!(url_decode_fully("100%", true), Cow::Borrowed(_)));
        assert!(matches!(url_decode_fully("a+b", true), Cow::Owned(_)));
    }

    #[test]
    fn test_body_rule_matching_both_forms_counts_once() {
        let engine = test_engine();
        // The tag matches as sent and again once decoded; the encoded quote
        // matches only once decoded.
        let body = "comment=<script>alert(1)</script>&id=1%27%20OR%20%271%27%3D%271";
        let raw: Vec<u32> = engine
            .check(body, "body")
            .iter()
            .map(|d| d.rule_id)
            .collect();
        assert!(!raw.is_empty());
        let ids: Vec<u32> = engine.check_body(body).iter().map(|d| d.rule_id).collect();
        for id in &raw {
            assert_eq!(
                ids.iter().filter(|i| *i == id).count(),
                raw.iter().filter(|i| *i == id).count(),
                "rule {id} counted again for the decoded form: {ids:?}"
            );
        }
        assert!(
            ids.iter().any(|id| !raw.contains(id)),
            "no rule matched only the decoded form: {ids:?}"
        );
    }
    use super::*;

    fn test_engine() -> WafEngine {
        let config = WafConfig {
            paranoia_level: 2,
            ..Default::default()
        };
        WafEngine::new(config).unwrap()
    }

    #[test]
    fn test_engine_creation() {
        let engine = test_engine();
        assert!(!engine.rules().is_empty());
    }

    #[test]
    fn test_sqli_detection() {
        let engine = test_engine();
        let detections = engine.check("' OR '1'='1", "query");
        assert!(!detections.is_empty());
    }

    #[test]
    fn test_xss_detection() {
        let engine = test_engine();
        let detections = engine.check("<script>alert('xss')</script>", "body");
        assert!(!detections.is_empty());
    }

    #[test]
    fn test_path_exclusion() {
        let config = WafConfig {
            exclude_paths: vec!["/health".to_string(), "/metrics".to_string()],
            ..Default::default()
        };
        let engine = WafEngine::new(config).unwrap();

        assert!(engine.is_excluded("/health"));
        assert!(engine.is_excluded("/health/ready"));
        assert!(!engine.is_excluded("/api/users"));
    }

    #[test]
    fn test_check_request() {
        let engine = test_engine();
        let mut headers = HashMap::new();
        headers.insert("User-Agent".to_string(), vec!["Mozilla/5.0".to_string()]);

        let detections = engine.check_request("/api/search", Some("q=UNION SELECT"), &headers);
        assert!(!detections.is_empty());
    }
}
