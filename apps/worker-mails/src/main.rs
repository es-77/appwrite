//! The mails queue's worker: renders email templates and delivers mail via `utopia-emails`.
//!
//! It reads the `v1-mails` queue from NATS JetStream or Redis, wherever the API publishes it, so
//! it works identically in self-hosted and multi-node installs.
//!
//! For platform/default mail it sends through a kept-alive `utopia_emails::SmtpTransport` wrapped in
//! `utopia_emails::Mailer`. For a project's own SMTP configuration it enforces the per-(project,
//! host) Redis circuit breaker, resolves the host through the configured external recursive DNS
//! servers against the SSRF destination policy, dials the checked IP directly with TLS certificate
//! verification against the hostname, and closes the session after delivery.
//!
//! Configuration is [`config::Config`]: the environment, over the YAML file named as the first
//! argument, if there is one. A value that is not valid stops the worker at its start.
//!
//! Spans go to stdout through utopia-span: one `worker.mails` span per message, written only when
//! it failed, is not `info`, or was a retry.

mod breaker;
mod config;
mod template;

use std::collections::{BTreeMap, HashMap};
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use opentelemetry::KeyValue;
use opentelemetry_otlp::{MetricExporter, WithExportConfig};
use opentelemetry_sdk::Resource;
use opentelemetry_sdk::metrics::{PeriodicReader, SdkMeterProvider};
use serde_json::Value;
use utopia_config::{Config as _, Environment, Errors, File, Yaml};
use utopia_emails::{
    Attachment, Mail, Mailer as UtopiaMailer, NoUnsubscribe, Recipient, SendError, SmtpConfig, SmtpTransport,
    TemplateRegistry, Transport,
};
use utopia_queue::{self as queue, Consume, Delivery, Worker};
use utopia_smtp::{HostValidator, PublicHostname};
use utopia_span::{Failure, Level, Span, Stdout};

use crate::breaker::{BreakerStore, GuardedSend, SmtpBreaker};
use crate::config::Config;
use crate::template::{RenderInput, ce_templates, extract_variables, json_to_php_string, render_mail};

/// The span of a message, as `app/worker.php` names the PHP worker's.
const ACTION: &str = "worker.mails";
const X_MAILER: &str = "Appwrite Mailer";

fn main() -> ExitCode {
    let config = match load() {
        Ok(config) => config,
        Err(errors) => {
            Span::set_exporters(vec![Arc::new(Stdout::new())]);
            let start = Span::new("process.start");
            start.set("queue.name", "v1-mails");
            start.finish_with(None, Some(Failure::new("process.start", errors.to_string())));
            return ExitCode::FAILURE;
        }
    };
    Span::set_exporters(vec![Arc::new(Stdout::new().sampler(sample))]);
    let start = span(&config, "process.start");
    let _ = rustls::crypto::ring::default_provider().install_default();

    // Outside the runtime: the exporter's blocking HTTP client runs its own.
    let meters = match meters(&config) {
        Ok(meters) => meters,
        Err(error) => {
            start.finish_with(None, Some(error));
            return ExitCode::FAILURE;
        }
    };

    let runtime = match tokio::runtime::Builder::new_current_thread().enable_all().build() {
        Ok(runtime) => runtime,
        Err(error) => {
            start.finish_with(None, Some(Failure::from_error(&error)));
            return ExitCode::FAILURE;
        }
    };

    let code = runtime.block_on(async {
        let stop = match queue::shutdown() {
            Ok(stop) => stop,
            Err(error) => {
                start.finish_with(None, Some(Failure::from_error(&error)));
                return ExitCode::FAILURE;
            }
        };
        match connect(config).await {
            Ok((runner, worker)) => {
                start.finish();
                let consume = Consume { concurrency: runner.config.concurrency as usize, prefetch: 0 };
                worker
                    .run(
                        consume,
                        stop,
                        |error| span(&runner.config, ACTION).finish_with(None, Some(Failure::from_error(&error))),
                        async |delivery: &Delivery| runner.handle(delivery).await,
                    )
                    .await;
                span(&runner.config, "process.stop").finish();
                ExitCode::SUCCESS
            }
            Err(error) => {
                start.finish_with(None, Some(error));
                ExitCode::FAILURE
            }
        }
    });

    drop(runtime);
    if let Some(meters) = meters {
        let _ = meters.shutdown();
    }
    code
}

/// The configuration: the environment, over the YAML file named as the first argument, if any.
fn load() -> Result<Config, Errors> {
    let environment = Environment::new();
    match std::env::args_os().nth(1) {
        Some(path) => Config::load(&[&File::new(path, Yaml), &environment]),
        None => Config::load(&[&environment]),
    }
}

/// The meter provider utopia-queue and utopia-emails record into, exporting as `app/worker.php`:
/// OTLP over HTTP once a minute, as service `mails` in namespace `_APP_EDITION`.
fn meters(config: &Config) -> Result<Option<SdkMeterProvider>, Failure> {
    let Some(endpoint) = config.metrics.clone() else {
        return Ok(None);
    };
    let exporter = MetricExporter::builder()
        .with_http()
        .with_endpoint(endpoint)
        .build()
        .map_err(|error| Failure::from_error(&error))?;
    let mut resource = Resource::builder_empty()
        .with_service_name("mails")
        .with_attribute(KeyValue::new("service.namespace", config.edition.clone()));
    if let Some(host) = config.hostname.clone() {
        resource = resource.with_attribute(KeyValue::new("service.instance.id", host));
    }
    let meters = SdkMeterProvider::builder()
        .with_resource(resource.build())
        .with_reader(PeriodicReader::builder(exporter).with_interval(Duration::from_secs(60)).build())
        .build();
    opentelemetry::global::set_meter_provider(meters.clone());
    Ok(Some(meters))
}

fn span(config: &Config, action: &str) -> Span {
    let span = Span::new(action);
    span.set("queue.name", config.queue.name.as_str());
    if let Some(region) = &config.region {
        span.set("region", region.as_str());
    }
    span
}

/// A `worker.*` span is written only when it failed, is not `info`, or is a retry. Every other
/// span, such as `process.start`, is written.
fn sample(span: &Span) -> bool {
    if span.error().is_some() || !span.action().starts_with("worker.") {
        return true;
    }
    span.get("level").as_str() != Some("info") || span.get("message.attempt").to_number() > 1.0
}

async fn connect(config: Config) -> Result<(MailRunner, Worker), Failure> {
    let start_err = |message: String| Failure::new("process.start", message);
    let lookup = config.dns_lookup().map_err(start_err)?;
    let destinations = config.destinations().map_err(start_err)?;
    let public_hostname = PublicHostname::new(destinations, lookup);

    let breakers = match config.cache_dsn() {
        Some(dsn) => Some(BreakerStore::from_dsn(&dsn).map_err(start_err)?),
        None => None,
    };

    let queue_dsn = config.queue_dsn();
    let worker = Worker::connect(&queue_dsn, &config.queue.name).await.map_err(|error| Failure::from_error(&error))?;

    let default_mailer = if config.smtp.host.trim().is_empty() {
        None
    } else {
        let transport: Arc<dyn Transport> = Arc::new(SmtpTransport::new(SmtpConfig {
            host: config.smtp.host.clone(),
            port: config.smtp.port as u16,
            username: config.smtp.username.expose().to_owned(),
            password: config.smtp.password.expose().to_owned(),
            secure: config.smtp.secure.clone(),
            auto_tls: false,
            x_mailer: X_MAILER.to_owned(),
            keep_alive: true,
            addresses: HashMap::new(),
            ..SmtpConfig::default()
        }));
        Some(UtopiaMailer::new(transport, NoUnsubscribe))
    };

    let runner = MailRunner { config, default_mailer, breakers, public_hostname, templates: ce_templates() };
    Ok((runner, worker))
}

struct MailRunner {
    config: Config,
    default_mailer: Option<UtopiaMailer<Arc<dyn Transport>, NoUnsubscribe>>,
    breakers: Option<BreakerStore>,
    public_hostname: PublicHostname,
    templates: TemplateRegistry,
}

impl MailRunner {
    async fn handle(&self, delivery: &Delivery) -> Result<(), queue::Failure> {
        self.process(
            delivery.envelope.pid.as_str(),
            delivery.attempts as i64 + 1,
            delivery.is_last_attempt,
            &delivery.envelope.payload,
        )
        .await
    }

    async fn process(
        &self,
        pid: &str,
        attempt: i64,
        is_last_attempt: bool,
        payload: &Value,
    ) -> Result<(), queue::Failure> {
        let message_span = span(&self.config, ACTION);
        message_span.set("message.id", pid).set("message.attempt", attempt);

        let Some(obj) = payload.as_object().filter(|m| !m.is_empty()) else {
            return finish_permanent(message_span, "Missing payload");
        };

        let project_id = obj.get("project").and_then(|p| p.get("$id")).map(json_to_php_string).unwrap_or_default();
        if !project_id.is_empty() && project_id != "console" {
            message_span.set("project.id", project_id.as_str());
        }

        let project_smtp = obj.get("smtp").and_then(Value::as_object).filter(|m| !m.is_empty());
        if project_smtp.is_none() && self.default_mailer.is_none() {
            return finish_retry(message_span, "Skipped mail processing. No SMTP configuration has been set.");
        }

        let mail_type = if project_smtp.is_none() { "cloud" } else { "smtp" };
        let recipient = obj.get("recipient").map(json_to_php_string).unwrap_or_default();
        let subject_raw = obj.get("subject").map(json_to_php_string).unwrap_or_default();
        let template_name = obj
            .get("template")
            .map(json_to_php_string)
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| "unknown".to_owned());
        let recipient_domain = recipient.rsplit_once('@').map(|(_, d)| d.to_ascii_lowercase()).unwrap_or_default();

        message_span
            .set("type", mail_type)
            .set("mail.template", template_name.as_str())
            .set("mail.smtp_type", mail_type)
            .set("mail.recipient_domain", recipient_domain.as_str());

        let variables = match extract_variables(obj.get("variables")) {
            Ok(v) => v,
            Err(err) => return finish_permanent(message_span, err),
        };
        let recipient_name = obj.get("name").map(json_to_php_string).unwrap_or_default();
        let body_raw = obj.get("body").map(json_to_php_string).unwrap_or_default();
        let preview_raw = obj.get("preview").map(json_to_php_string).unwrap_or_default();
        let body_template = obj.get("bodyTemplate").map(json_to_php_string).unwrap_or_default();

        let host = format!("{}://{}", self.config.protocol(), self.config.mail.console_domain);
        let year = current_year_utc();

        let rendered = match render_mail(
            &self.templates,
            &RenderInput {
                subject: &subject_raw,
                body: &body_raw,
                preview: &preview_raw,
                body_template: &body_template,
                variables: &variables,
                host: &host,
                year: &year,
            },
        ) {
            Ok(r) => r,
            Err(err) => return finish_permanent(message_span, err),
        };

        let mut breaker: Option<Arc<SmtpBreaker>> = None;
        let smtp_host = project_smtp.and_then(|s| s.get("host")).map(json_to_php_string).unwrap_or_default();

        if mail_type == "smtp" {
            message_span.set("mail.smtp_host", smtp_host.as_str());

            if let Some(store) = &self.breakers
                && let Some(b) = store.breaker(&project_id, &smtp_host, &message_span).await
            {
                if b.is_open(&message_span).await {
                    message_span.set("mail.status", "skipped").set("mail.breaker", "open");
                    message_span.finish_with(Some(Level::Warn), None);
                    return Ok(());
                }
                breaker = Some(b);
            }

            let validator = HostValidator::new(&self.public_hostname);
            if let Err(reason) = validator.validate_unresolved(&smtp_host).await {
                message_span
                    .set("mail.status", "skipped")
                    .set("mail.error", "host")
                    .set("mail.error.message", reason.as_str());
                message_span.finish_with(Some(Level::Warn), None);
                return Ok(());
            }
        }

        // Resolve from/replyTo using fallback hierarchy: Custom options > SMTP config > Defaults.
        let default_from_email = self.config.mail.from_email.clone();
        let default_from_name = self.config.default_from_name();

        let mut from_email = project_smtp
            .and_then(|s| s.get("senderEmail"))
            .filter(|v| !v.is_null())
            .map(json_to_php_string)
            .unwrap_or_else(|| default_from_email.clone());
        let mut from_name = project_smtp
            .and_then(|s| s.get("senderName"))
            .filter(|v| !v.is_null())
            .map(json_to_php_string)
            .unwrap_or_else(|| default_from_name.clone());
        let mut reply_to = default_from_email;
        let mut reply_to_name = default_from_name;

        let custom = obj.get("customMailOptions").and_then(Value::as_object);
        if let Some(val) = custom.and_then(|c| non_empty_field(c, "senderEmail")) {
            from_email = val;
        }
        if let Some(val) = custom.and_then(|c| non_empty_field(c, "senderName")) {
            from_name = val;
        }

        let custom_reply_email = custom.and_then(|c| non_empty_field(c, "replyToEmail"));
        let custom_reply_name = custom.and_then(|c| non_empty_field(c, "replyToName"));
        if custom_reply_email.is_some() || custom_reply_name.is_some() {
            if let Some(val) = custom_reply_email {
                reply_to = val;
            }
            if let Some(val) = custom_reply_name {
                reply_to_name = val;
            }
        } else if let Some(s) = project_smtp {
            let smtp_reply_email = non_empty_field(s, "replyToEmail").or_else(|| non_empty_field(s, "replyTo"));
            if let Some(val) = smtp_reply_email {
                reply_to = val;
            } else if let Some(val) = s.get("senderEmail").filter(|v| !v.is_null()).map(json_to_php_string) {
                reply_to = val;
            }

            if let Some(val) = non_empty_field(s, "replyToName") {
                reply_to_name = val;
            } else if let Some(val) = s.get("senderName").filter(|v| !v.is_null()).map(json_to_php_string) {
                reply_to_name = val;
            }
        }

        let headers = extract_headers(obj.get("headers"));
        let mut attachments = Vec::new();
        if let Some(att) = obj.get("attachment").and_then(Value::as_object)
            && let Some(content_b64) = non_empty_field(att, "content")
        {
            let compact: String = content_b64.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            let decoded = BASE64.decode(compact.as_bytes()).unwrap_or_default();
            let filename = att
                .get("filename")
                .filter(|v| !v.is_null())
                .map(json_to_php_string)
                .unwrap_or_else(|| "unknown.file".to_owned());
            let content_type = att
                .get("type")
                .filter(|v| !v.is_null())
                .map(json_to_php_string)
                .unwrap_or_else(|| "plain/text".to_owned());
            attachments.push(Attachment::new(filename, content_type, decoded));
        }

        let reply_to_opt =
            if reply_to.is_empty() || reply_to == "0" { None } else { Some(Recipient::named(reply_to, reply_to_name)) };

        let email = Mail::single(
            Recipient::named(from_email, from_name),
            Recipient::named(recipient, recipient_name),
            rendered.subject,
            rendered.body,
        )
        .with_reply_to(reply_to_opt)
        .with_attachments(attachments)
        .with_headers(headers)
        .with_template(template_name)
        .with_origin("internal");

        // Validate message before resolving project DNS so malformed addresses skip cleanly.
        if let Err(err) = email.validate() {
            message_span
                .set("mail.status", "skipped")
                .set("mail.error", err.code())
                .set("mail.error.message", err.to_string().as_str());
            message_span.finish_with(Some(Level::Warn), None);
            return Ok(());
        }

        let mut breaker_tripped = false;
        let send_result = if let Some(s) = project_smtp {
            let validator = HostValidator::new(&self.public_hostname);
            let addresses = match validator.addresses(&smtp_host).await {
                Ok(addrs) => addrs,
                Err(err) => {
                    if is_last_attempt {
                        abandon(message_span, &err);
                        return Ok(());
                    }
                    message_span.set("mail.status", "failure").set("mail.error.message", err.as_str());
                    return finish_retry(message_span, format!("Error sending mail: {err}"));
                }
            };
            let port = s
                .get("port")
                .and_then(|v| v.as_u64().or_else(|| json_to_php_string(v).parse::<u64>().ok()))
                .unwrap_or(25) as u16;
            let project_mailer = UtopiaMailer::new(
                SmtpTransport::new(SmtpConfig {
                    host: smtp_host.clone(),
                    port,
                    username: s.get("username").filter(|v| !v.is_null()).map(json_to_php_string).unwrap_or_default(),
                    password: s.get("password").filter(|v| !v.is_null()).map(json_to_php_string).unwrap_or_default(),
                    secure: s.get("secure").filter(|v| !v.is_null()).map(json_to_php_string).unwrap_or_default(),
                    auto_tls: false,
                    x_mailer: X_MAILER.to_owned(),
                    keep_alive: false,
                    addresses,
                    ..SmtpConfig::default()
                }),
                NoUnsubscribe,
            );
            match &breaker {
                Some(b) => match b.send(&message_span, || project_mailer.send(&email)).await {
                    GuardedSend::Open => {
                        message_span.set("mail.status", "skipped").set("mail.breaker", "open");
                        message_span.finish_with(Some(Level::Warn), None);
                        return Ok(());
                    }
                    GuardedSend::ProbeSaturated => {
                        message_span.set("mail.status", "failure").set("mail.breaker", "half_open");
                        return finish_retry(message_span, "Project SMTP circuit breaker probe in flight");
                    }
                    GuardedSend::AuthRefused { failure, tripped } => {
                        breaker_tripped = tripped;
                        Err(SendError::Delivery(failure))
                    }
                    GuardedSend::Completed(res) => res,
                },
                None => project_mailer.send(&email).await,
            }
        } else {
            self.default_mailer.as_ref().expect("checked above").send(&email).await
        };

        match send_result {
            Ok(outcome) if outcome.delivered == 0 => {
                let reason = outcome.results.iter().find_map(|r| r.error.as_deref()).unwrap_or("Unknown error");
                if mail_type == "smtp" && is_last_attempt {
                    abandon(message_span, reason);
                    return Ok(());
                }
                message_span.set("mail.status", "failure").set("mail.error.message", reason);
                finish_retry(message_span, format!("Error sending mail: {reason}"))
            }
            Ok(_) => {
                message_span.set("mail.status", "success");
                message_span.finish();
                Ok(())
            }
            Err(SendError::Validation(err)) => {
                message_span
                    .set("mail.status", "skipped")
                    .set("mail.error", err.code())
                    .set("mail.error.message", err.to_string().as_str());
                message_span.finish_with(Some(Level::Warn), None);
                Ok(())
            }
            Err(SendError::Unsubscribe(err)) => {
                message_span
                    .set("mail.status", "refused")
                    .set("mail.error", "unsubscribe")
                    .set("mail.error.message", err.to_string().as_str());
                message_span.finish_with(Some(Level::Warn), None);
                Ok(())
            }
            Err(SendError::Rejected(msg)) => {
                message_span
                    .set("mail.status", "skipped")
                    .set("mail.error", "provider_rejected")
                    .set("mail.error.message", msg.as_str());
                message_span.finish_with(Some(Level::Warn), None);
                Ok(())
            }
            Err(SendError::Unconfirmed(msg)) => {
                // Post-dot drop/421: server may have queued the message; do not retry and double-send.
                message_span.set("mail.status", "unconfirmed").set("mail.error.message", msg.as_str());
                message_span.finish_with(Some(Level::Warn), None);
                Ok(())
            }
            Err(SendError::Delivery(failure)) => {
                if mail_type == "smtp" && failure.permanent {
                    message_span.set("mail.status", "refused").set("mail.refused", failure.code as i64);
                    if breaker_tripped {
                        message_span.set("mail.breaker", "tripped");
                    }
                    message_span.finish_with(Some(Level::Warn), None);
                    return Ok(());
                }

                if mail_type == "smtp" && is_last_attempt {
                    abandon(message_span, &failure.message);
                    return Ok(());
                }

                message_span.set("mail.status", "failure").set("mail.error.message", failure.message.as_str());
                finish_retry(message_span, format!("Error sending mail: {}", failure.message))
            }
        }
    }
}

fn abandon(message_span: Span, reason: &str) {
    message_span.set("mail.status", "abandoned").set("mail.error.message", reason);
    message_span.finish_with(Some(Level::Warn), None);
}

fn finish_retry(message_span: Span, error: impl Into<String>) -> Result<(), queue::Failure> {
    message_span.finish_with(None, Some(Failure::new("Exception", error.into())));
    Err(queue::Failure::Retry)
}

fn finish_permanent(message_span: Span, error: impl Into<String>) -> Result<(), queue::Failure> {
    message_span.finish_with(None, Some(Failure::new("PermanentFailure", error.into())));
    Err(queue::Failure::Permanent)
}

fn non_empty_field(map: &serde_json::Map<String, Value>, key: &str) -> Option<String> {
    let val = map.get(key)?;
    if val.is_null() {
        return None;
    }
    let s = json_to_php_string(val);
    if s.is_empty() || s == "0" { None } else { Some(s) }
}

fn extract_headers(value: Option<&Value>) -> BTreeMap<String, String> {
    let mut headers = BTreeMap::new();
    if let Some(map) = value.and_then(Value::as_object) {
        for (k, v) in map {
            headers.insert(k.clone(), json_to_php_string(v));
        }
    }
    headers
}

fn current_year_utc() -> String {
    let secs = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs() as i64).unwrap_or(0);
    String::from_utf8_lossy(&php_std::datetime::gmdate(b"Y", secs)).into_owned()
}

#[cfg(test)]
mod tests {
    use serde_json::json;
    use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
    use tokio::net::TcpListener;
    use tokio::sync::Mutex;
    use utopia_circuit_breaker::{SharedTable, Table};
    use utopia_client::{IpRange, PublicInternet};
    use utopia_smtp::RecursiveLookup;

    use super::*;

    fn test_config(smtp_host: &str, smtp_port: u16) -> Config {
        Config::load(&[&Environment::from_iter([
            ("_APP_SMTP_HOST", smtp_host),
            ("_APP_SMTP_PORT", &smtp_port.to_string()),
            ("_APP_CONSOLE_DOMAIN", "console.example.test"),
            ("_APP_SYSTEM_EMAIL_ADDRESS", "noreply@appwrite.io"),
            ("_APP_SYSTEM_EMAIL_NAME", "Appwrite%20Test"),
        ])])
        .unwrap()
    }

    async fn mock_smtp_server(
        auth_reply: Option<&'static str>,
        rcpt_reply: &'static str,
    ) -> (u16, Arc<Mutex<Vec<String>>>) {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let port = listener.local_addr().unwrap().port();
        let received = Arc::new(Mutex::new(Vec::<String>::new()));
        let recv = received.clone();
        tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let recv = recv.clone();
                tokio::spawn(async move {
                    let mut reader = BufReader::new(stream);
                    let _ = reader.get_mut().write_all(b"220 mock.smtp ESMTP\r\n").await;
                    let mut line = String::new();
                    loop {
                        line.clear();
                        if reader.read_line(&mut line).await.unwrap_or(0) == 0 {
                            break;
                        }
                        let cmd = line.trim();
                        if cmd.starts_with("EHLO") {
                            let _ = reader.get_mut().write_all(b"250-mock.smtp\r\n250 AUTH PLAIN\r\n").await;
                        } else if cmd.starts_with("AUTH PLAIN") {
                            let reply = auth_reply.unwrap_or("235 OK\r\n");
                            let _ = reader.get_mut().write_all(reply.as_bytes()).await;
                        } else if cmd.starts_with("MAIL FROM") || cmd == "RSET" {
                            let _ = reader.get_mut().write_all(b"250 OK\r\n").await;
                        } else if cmd.starts_with("RCPT TO") {
                            let _ = reader.get_mut().write_all(rcpt_reply.as_bytes()).await;
                        } else if cmd == "DATA" {
                            let _ = reader.get_mut().write_all(b"354 End data\r\n").await;
                            let mut data = String::new();
                            loop {
                                let mut d = String::new();
                                if reader.read_line(&mut d).await.unwrap_or(0) == 0 {
                                    break;
                                }
                                if d == ".\r\n" {
                                    break;
                                }
                                data.push_str(&d);
                            }
                            recv.lock().await.push(data);
                            let _ = reader.get_mut().write_all(b"250 Queued\r\n").await;
                        } else if cmd == "QUIT" {
                            let _ = reader.get_mut().write_all(b"221 Bye\r\n").await;
                            break;
                        }
                    }
                });
            }
        });
        (port, received)
    }

    fn make_runner(config: Config, allow_loopback: bool) -> MailRunner {
        let default_mailer = if config.smtp.host.is_empty() {
            None
        } else {
            let transport: Arc<dyn Transport> = Arc::new(SmtpTransport::new(SmtpConfig {
                host: config.smtp.host.clone(),
                port: config.smtp.port as u16,
                x_mailer: X_MAILER.to_owned(),
                keep_alive: true,
                ..SmtpConfig::default()
            }));
            Some(UtopiaMailer::new(transport, NoUnsubscribe))
        };
        let destinations = if allow_loopback {
            PublicInternet::with_allowed([IpRange::parse("127.0.0.1/32").unwrap()])
        } else {
            PublicInternet::new()
        };
        MailRunner {
            config,
            default_mailer,
            breakers: Some(BreakerStore::ready(Arc::new(Table::new(SharedTable::default(), "smtp-breaker:")))),
            public_hostname: PublicHostname::new(destinations, RecursiveLookup::new(&["127.0.0.1:1"]).unwrap()),
            templates: ce_templates(),
        }
    }

    #[tokio::test]
    async fn renders_and_delivers_default_smtp_mail() {
        let (port, received) = mock_smtp_server(None, "250 OK\r\n").await;
        let runner = make_runner(test_config("127.0.0.1", port), false);
        let payload = json!({
            "project": {"$id": "proj-1"},
            "smtp": [],
            "recipient": "legacy@example.test",
            "name": "Legacy User",
            "subject": "Hello {{name}}",
            "body": "Body {{b}}{{name}}{{/b}}",
            "bodyTemplate": "",
            "variables": {"name": "Legacy"},
            "customMailOptions": {
                "senderEmail": "sender@example.test",
                "senderName": "Custom Sender",
                "replyToEmail": "reply@example.test",
                "replyToName": "Custom Reply"
            }
        });

        runner.process("p1", 1, false, &payload).await.unwrap();
        let sent = received.lock().await;
        assert_eq!(sent.len(), 1);
        assert!(sent[0].contains("Subject: Hello Legacy\r\n"));
        assert!(sent[0].contains("From: \"Custom Sender\" <sender@example.test>\r\n"));
        assert!(sent[0].contains("Reply-To: \"Custom Reply\" <reply@example.test>\r\n"));
        assert!(sent[0].contains("Body <strong>Legacy</strong>"));
    }

    #[tokio::test]
    async fn skips_invalid_recipient_without_sending() {
        let (port, received) = mock_smtp_server(None, "250 OK\r\n").await;
        let runner = make_runner(test_config("127.0.0.1", port), false);
        let payload = json!({
            "project": {"$id": "proj-1"},
            "smtp": [],
            "recipient": "john@c.c",
            "name": "John",
            "subject": "Hello",
            "body": "Body",
            "bodyTemplate": "",
            "variables": {}
        });

        runner.process("p1", 1, false, &payload).await.unwrap();
        assert!(received.lock().await.is_empty());
    }

    #[tokio::test]
    async fn skips_private_project_smtp_host_without_dialing() {
        let (port, received) = mock_smtp_server(None, "250 OK\r\n").await;
        let runner = make_runner(test_config("127.0.0.1", port), false);
        let payload = json!({
            "project": {"$id": "proj-1"},
            "smtp": {"host": "10.0.0.1", "port": 25, "senderEmail": "sender@example.test"},
            "recipient": "john@example.test",
            "name": "John",
            "subject": "Hello",
            "body": "Body",
            "bodyTemplate": "",
            "variables": {}
        });

        runner.process("p1", 1, false, &payload).await.unwrap();
        assert!(received.lock().await.is_empty());
    }

    #[tokio::test]
    async fn opens_project_smtp_breaker_after_five_auth_refusals() {
        let (port, _) = mock_smtp_server(Some("535 5.7.8 Invalid credentials\r\n"), "250 OK\r\n").await;
        let runner = make_runner(test_config("127.0.0.1", port), true);
        let payload = json!({
            "project": {"$id": "proj-breaker"},
            "smtp": {
                "host": "127.0.0.1",
                "port": port,
                "username": "bad",
                "password": "wrong",
                "senderEmail": "sender@example.test"
            },
            "recipient": "john@example.test",
            "name": "John",
            "subject": "Hello",
            "body": "Body",
            "bodyTemplate": "",
            "variables": {}
        });

        // Permanent 535 refusals are acknowledged and trip the circuit breaker on the 5th failure.
        for _ in 0..5 {
            runner.process("p1", 1, false, &payload).await.unwrap();
        }
        let span = Span::new("check");
        let breaker = runner.breakers.as_ref().unwrap().breaker("proj-breaker", "127.0.0.1", &span).await.unwrap();
        assert!(breaker.is_open(&span).await);
    }

    #[tokio::test]
    async fn delivers_project_smtp_when_breaker_cache_is_unreachable() {
        let closed = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let closed_port = closed.local_addr().unwrap().port();
        drop(closed);

        let (smtp_port, received) = mock_smtp_server(None, "250 OK\r\n").await;
        let mut runner = make_runner(test_config("", 25), true);
        runner.breakers = Some(BreakerStore::from_dsn(&format!("redis://127.0.0.1:{closed_port}")).unwrap());

        let payload = json!({
            "project": {"$id": "proj-cache-down"},
            "smtp": {"host": "127.0.0.1", "port": smtp_port, "senderEmail": "sender@example.test"},
            "recipient": "john@example.test",
            "name": "John",
            "subject": "Hello",
            "body": "Body",
            "bodyTemplate": "",
            "variables": {}
        });

        runner.process("p1", 1, false, &payload).await.unwrap();
        assert_eq!(received.lock().await.len(), 1);
    }

    #[tokio::test]
    async fn retries_transient_project_smtp_failure_and_abandons_on_last_attempt() {
        let (port, _) = mock_smtp_server(None, "451 Try again later\r\n").await;
        let runner = make_runner(test_config("127.0.0.1", port), true);
        let payload = json!({
            "project": {"$id": "proj-retry"},
            "smtp": {"host": "127.0.0.1", "port": port, "senderEmail": "sender@example.test"},
            "recipient": "john@example.test",
            "name": "John",
            "subject": "Hello",
            "body": "Body",
            "bodyTemplate": "",
            "variables": {}
        });

        assert_eq!(runner.process("p1", 1, false, &payload).await, Err(queue::Failure::Retry));
        // On last attempt on NATS, project SMTP failures are abandoned (acknowledged).
        assert_eq!(runner.process("p1", 3, true, &payload).await, Ok(()));
    }

    #[tokio::test]
    async fn retries_when_transport_returns_zero_delivered_recipients() {
        use std::future::Future;
        use std::pin::Pin;
        use utopia_emails::{DeliveryStatus, RecipientOutcome, SendOutcome, TransportError};

        struct ZeroDeliveredTransport;

        impl Transport for ZeroDeliveredTransport {
            fn name(&self) -> &'static str {
                "zero"
            }

            fn send<'life0, 'life1, 'async_trait>(
                &'life0 self,
                mail: &'life1 Mail,
            ) -> Pin<Box<dyn Future<Output = Result<SendOutcome, TransportError>> + Send + 'async_trait>>
            where
                'life0: 'async_trait,
                'life1: 'async_trait,
                Self: 'async_trait,
            {
                let recipient = mail.to[0].email.clone();
                Box::pin(async move {
                    Ok(SendOutcome {
                        delivered: 0,
                        results: vec![RecipientOutcome {
                            recipient,
                            status: DeliveryStatus::Failed,
                            error: Some("451 4.7.1 Greylisted, try again later".into()),
                        }],
                    })
                })
            }
        }

        let mut runner = make_runner(test_config("", 25), false);
        runner.default_mailer = Some(UtopiaMailer::new(Arc::new(ZeroDeliveredTransport), NoUnsubscribe));
        let payload = json!({
            "project": {"$id": "proj-1"},
            "smtp": [],
            "recipient": "john@example.test",
            "name": "John",
            "subject": "Hello",
            "body": "Body",
            "bodyTemplate": "",
            "variables": {}
        });

        assert_eq!(runner.process("p1", 1, false, &payload).await, Err(queue::Failure::Retry));
    }

    #[test]
    fn worker_spans_sample_errors_non_info_and_retries_only() {
        let ok = Span::new(ACTION);
        ok.set("level", "info").set("message.attempt", 1).set("span.duration", 60.0);
        assert!(!sample(&ok));

        let retry = Span::new(ACTION);
        retry.set("level", "info").set("message.attempt", 2);
        assert!(sample(&retry));

        let warn = Span::new(ACTION);
        warn.set("level", "warn").set("message.attempt", 1);
        assert!(sample(&warn));

        let failed = Span::new(ACTION);
        failed.set("level", "info").set_error(Failure::new("Error", "boom"));
        assert!(sample(&failed));

        let start = Span::new("process.start");
        start.set("level", "info");
        assert!(sample(&start));
    }
}
