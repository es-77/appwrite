//! Appwrite CE email templates and variable adaptation on top of `utopia_emails::TemplateRegistry`.

use std::collections::BTreeMap;

use serde_json::Value;
use utopia_emails::{EmailRenderInput, RenderedMail, TemplateRegistry, escape_html};

/// Embedded CE email templates so the binary also works without `/usr/src/code` on disk.
const CE_TEMPLATES: &[(&str, &str)] = &[
    ("locale/templates/email-base.tpl", include_str!("../../../app/config/locale/templates/email-base.tpl")),
    (
        "locale/templates/email-base-styled.tpl",
        include_str!("../../../app/config/locale/templates/email-base-styled.tpl"),
    ),
    (
        "locale/templates/email-inner-base.tpl",
        include_str!("../../../app/config/locale/templates/email-inner-base.tpl"),
    ),
    ("locale/templates/email-alert.tpl", include_str!("../../../app/config/locale/templates/email-alert.tpl")),
    (
        "locale/templates/email-certificate-failed.tpl",
        include_str!("../../../app/config/locale/templates/email-certificate-failed.tpl"),
    ),
    (
        "locale/templates/email-domain-verified.tpl",
        include_str!("../../../app/config/locale/templates/email-domain-verified.tpl"),
    ),
    (
        "locale/templates/email-export-failed.tpl",
        include_str!("../../../app/config/locale/templates/email-export-failed.tpl"),
    ),
    ("locale/templates/email-magic-url.tpl", include_str!("../../../app/config/locale/templates/email-magic-url.tpl")),
    (
        "locale/templates/email-mfa-challenge.tpl",
        include_str!("../../../app/config/locale/templates/email-mfa-challenge.tpl"),
    ),
    ("locale/templates/email-otp.tpl", include_str!("../../../app/config/locale/templates/email-otp.tpl")),
    (
        "locale/templates/email-session-alert.tpl",
        include_str!("../../../app/config/locale/templates/email-session-alert.tpl"),
    ),
    ("locale/templates/email-smtp-test.tpl", include_str!("../../../app/config/locale/templates/email-smtp-test.tpl")),
    (
        "locale/templates/email-webhook-failed.tpl",
        include_str!("../../../app/config/locale/templates/email-webhook-failed.tpl"),
    ),
];

/// Parameters for rendering a queued mail payload.
pub struct RenderInput<'a> {
    pub subject: &'a str,
    pub body: &'a str,
    pub preview: &'a str,
    pub body_template: &'a str,
    pub variables: &'a BTreeMap<String, String>,
    pub host: &'a str,
    pub year: &'a str,
}

/// Build the default CE template registry with disk fallback enabled for local dev overrides.
pub fn ce_templates() -> TemplateRegistry {
    let mut registry = TemplateRegistry::new().with_default("locale/templates/email-base.tpl").with_disk_fallback(true);
    registry.register_many(CE_TEMPLATES.iter().copied());
    registry
}

/// Render an Appwrite mail using `templates`, injecting `host`, `year`, rich-text `{{b}}`/`{{/b}}`,
/// and Appwrite's `{{unsubscribeLink}}` markup.
pub fn render_mail(templates: &TemplateRegistry, input: &RenderInput<'_>) -> Result<RenderedMail, String> {
    let mut vars = input.variables.clone();
    vars.insert("host".to_owned(), input.host.to_owned());
    vars.insert("year".to_owned(), input.year.to_owned());

    let mut raw_tokens = BTreeMap::new();
    raw_tokens.insert("{{b}}".to_owned(), "<strong>".to_owned());
    raw_tokens.insert("{{/b}}".to_owned(), "</strong>".to_owned());
    let unsubscribe_url = vars.get("unsubscribeUrl").map(String::as_str).unwrap_or("");
    raw_tokens.insert("{{unsubscribeLink}}".to_owned(), unsubscribe_link(unsubscribe_url));

    templates
        .render_email(&EmailRenderInput {
            subject: input.subject,
            body: input.body,
            preview: input.preview,
            layout: input.body_template,
            vars: &vars,
            raw_tokens: &raw_tokens,
        })
        .map_err(|e| e.to_string())
}

/// Convert JSON `variables` object into string values as PHP's `Template::setParam` / `strtr` sees them.
pub fn extract_variables(value: Option<&Value>) -> Result<BTreeMap<String, String>, String> {
    let mut vars = BTreeMap::new();
    let Some(map) = value.and_then(Value::as_object) else {
        return Ok(vars);
    };
    for (key, val) in map {
        if key.contains('.') {
            return Err("$key can't contain a dot \".\" character".to_owned());
        }
        vars.insert(key.clone(), json_to_php_string(val));
    }
    Ok(vars)
}

/// Coerce a JSON scalar value to a PHP string (`true` -> `"1"`, `false`/`null` -> `""`).
pub fn json_to_php_string(value: &Value) -> String {
    match value {
        Value::String(s) => s.clone(),
        Value::Number(n) => {
            if let Some(i) = n.as_i64() {
                i.to_string()
            } else if let Some(u) = n.as_u64() {
                u.to_string()
            } else {
                php_std::number::to_string(n.as_f64().unwrap_or(0.0))
            }
        }
        Value::Bool(true) => "1".to_owned(),
        _ => String::new(),
    }
}

/// Render `Appwrite\Alert\Unsubscribe::link()`.
fn unsubscribe_link(url: &str) -> String {
    if url.is_empty() {
        return String::new();
    }
    format!(
        "<td style=\"color: #e8e9f0\"><div style=\"margin: 0 8px\">|</div></td><td><a href=\"{}\">Unsubscribe</a></td>",
        escape_html(url),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn renders_subject_heading_body_preview_and_unsubscribe_link() {
        let mut vars = BTreeMap::new();
        vars.insert("name".to_owned(), "Ada <admin>".to_owned());
        vars.insert("heading".to_owned(), "Hi {{name}}".to_owned());
        vars.insert("unsubscribeUrl".to_owned(), "https://example.test/unsub?a=1&b=2".to_owned());

        let mut templates = TemplateRegistry::new().with_default("base.tpl");
        templates.register(
            "base.tpl",
            "<h1>{{heading}}</h1><pre>{{preview}}{{previewWhitespace}}</pre><main>{{body}}</main>{{unsubscribeLink}}",
        );

        let rendered = render_mail(
            &templates,
            &RenderInput {
                subject: "Welcome <b>{{name}}</b>",
                body: "Hello {{b}}{{name}}{{/b}}",
                preview: "Short preview",
                body_template: "",
                variables: &vars,
                host: "https://console.test",
                year: "2026",
            },
        )
        .unwrap();

        assert_eq!(rendered.subject, "Welcome Ada ");
        assert!(rendered.body.contains("<h1>Hi Ada &lt;admin&gt;</h1>"));
        assert!(rendered.body.contains("<main>Hello <strong>Ada &lt;admin&gt;</strong></main>"));
        assert!(rendered.body.contains("href=\"https://example.test/unsub?a=1&amp;b=2\""));
        assert!(rendered.body.contains("Short preview&#x200C;&nbsp;"));
    }
}
