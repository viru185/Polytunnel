//! Reading the sign-in pages: a tolerant scan of the HTML for its forms (inputs, selects and
//! their labels), the page's heading and message, a `<meta>` refresh, and the JSON form newer
//! logon pages build with JavaScript.
//!
//! This is not a general HTML parser: it reads tags and text in order, skips comments, scripts
//! and styles, and never fails. Whatever it cannot make sense of is left out.

use polytunnel_core::xml::decode_entities;

/// The kind of a form input.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputKind {
    Text,
    Password,
    Hidden,
    /// A checkbox or radio button: sent when ticked.
    Check,
    /// Buttons, files and anything else: not shown, not sent.
    Other,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Input {
    pub name: String,
    pub kind: InputKind,
    /// Its `<label>`, else its placeholder, else its name.
    pub label: String,
    /// The value it comes with (hidden inputs carry theirs back).
    pub value: String,
    /// Checkboxes and radio buttons: ticked.
    pub checked: bool,
    pub disabled: bool,
}

/// A drop-down list (the domain list): `(value, label)` pairs and the one chosen.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Select {
    pub name: String,
    pub label: String,
    pub options: Vec<(String, String)>,
    /// What a browser would send: the `selected` option, else the first.
    pub selected: Option<String>,
}

/// One form of a page.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Form {
    pub id: String,
    /// The page's heading.
    pub title: Option<String>,
    /// The page's message (an instruction, or why the last answer was turned down).
    pub message: Option<String>,
    /// Why the last answer was turned down; set by the sign-in when the same question comes
    /// back, or after the server's error page.
    pub error: Option<String>,
    /// Where the answers go (empty: the page's own address).
    pub action: String,
    pub inputs: Vec<Input>,
    pub selects: Vec<Select>,
}

impl Form {
    /// The inputs the user answers (text and password).
    pub fn questions(&self) -> impl Iterator<Item = &Input> {
        self.inputs.iter().filter(|i| {
            matches!(i.kind, InputKind::Text | InputKind::Password)
                && !i.disabled
                && !i.name.is_empty()
        })
    }

    /// Does the form hand the sign-in to a SAML identity provider?
    pub fn is_saml(&self) -> bool {
        self.inputs
            .iter()
            .any(|i| i.name == "SAMLRequest" || i.name == "SAMLResponse")
    }
}

/// What a page holds.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Page {
    pub forms: Vec<Form>,
    /// Where a `<meta http-equiv="refresh">` sends the browser.
    pub refresh: Option<String>,
    /// The visible text, with white space collapsed.
    pub text: String,
}

/// The id of the logon form on BIG-IP's pages.
pub const LOGON_FORM: &str = "auth_form";
/// The cells of BIG-IP's logon table that hold the heading and the message.
const HEADER_ID: &str = "credentials_table_header";
const MESSAGE_ID: &str = "credentials_table_postheader";
/// Longest page text kept, in characters.
const MAX_TEXT: usize = 2000;

/// Reads a page.
pub fn parse_page(html: &str) -> Page {
    let tokens = tokenize(html);
    let mut page = Page::default();
    let mut forms: Vec<Form> = Vec::new();
    let mut open_form: Option<usize> = None;
    // Inputs and their element ids, to find their labels at the end.
    let mut input_ids: Vec<(usize, usize, String)> = Vec::new();
    let mut labels: Vec<(String, String)> = Vec::new();
    let mut label: Option<(String, String)> = None;
    let mut select: Option<Select> = None;
    let mut option: Option<(Option<String>, bool, String)> = None;
    let mut capture: Option<Capture> = None;
    let mut title = None;
    let mut message = None;

    for token in &tokens {
        // The heading and message cells.
        if let Some(c) = &mut capture {
            match token {
                Token::Start { name, .. } if *name == c.tag => c.depth += 1,
                Token::End(name) if *name == c.tag => {
                    if c.depth == 0 {
                        let text = collapse(&c.text);
                        let text = (!text.is_empty()).then_some(text);
                        if c.message {
                            message = text;
                        } else {
                            title = text;
                        }
                        capture = None;
                    } else {
                        c.depth -= 1;
                    }
                }
                Token::Start { name, .. } if name == "br" => c.text.push(' '),
                Token::Text(text) => c.text.push_str(text),
                _ => {}
            }
        }
        match token {
            Token::Text(text) => {
                if page.text.len() < MAX_TEXT {
                    page.text.push(' ');
                    page.text.push_str(text);
                }
                if let Some((_, l)) = &mut label {
                    l.push_str(text);
                }
                if let Some((_, _, t)) = &mut option {
                    t.push_str(text);
                }
            }
            Token::Start { name, attrs, .. } => {
                let attr = |key: &str| {
                    attrs
                        .iter()
                        .find(|(k, _)| k == key)
                        .map(|(_, v)| v.as_str())
                };
                if capture.is_none()
                    && let Some(id) = attr("id")
                    && (id == HEADER_ID || id == MESSAGE_ID)
                {
                    capture = Some(Capture {
                        tag: name.clone(),
                        depth: 0,
                        text: String::new(),
                        message: id == MESSAGE_ID,
                    });
                }
                match name.as_str() {
                    "form" => {
                        forms.push(Form {
                            id: attr("id").or(attr("name")).unwrap_or_default().to_string(),
                            title: None,
                            message: None,
                            error: None,
                            action: attr("action").unwrap_or_default().trim().to_string(),
                            inputs: Vec::new(),
                            selects: Vec::new(),
                        });
                        open_form = Some(forms.len() - 1);
                    }
                    "input" => {
                        let Some(f) = open_form else { continue };
                        let kind =
                            match attr("type").unwrap_or("text").to_ascii_lowercase().as_str() {
                                "text" | "email" | "tel" | "number" | "" => InputKind::Text,
                                "password" => InputKind::Password,
                                "hidden" => InputKind::Hidden,
                                "checkbox" | "radio" => InputKind::Check,
                                _ => InputKind::Other,
                            };
                        let name = attr("name").unwrap_or_default().to_string();
                        let label = attr("placeholder")
                            .map(str::trim)
                            .filter(|p| !p.is_empty())
                            .map_or_else(|| name.clone(), str::to_string);
                        forms[f].inputs.push(Input {
                            name,
                            kind,
                            label,
                            value: attr("value").unwrap_or_default().to_string(),
                            checked: attr("checked").is_some(),
                            disabled: attr("disabled").is_some(),
                        });
                        if let Some(id) = attr("id").filter(|id| !id.is_empty()) {
                            input_ids.push((f, forms[f].inputs.len() - 1, id.to_string()));
                        }
                    }
                    "label" => {
                        if let Some(target) = attr("for") {
                            label = Some((target.to_string(), String::new()));
                        }
                    }
                    "select" => {
                        if attr("disabled").is_none() {
                            select = Some(Select {
                                name: attr("name").unwrap_or_default().to_string(),
                                label: attr("id").unwrap_or_default().to_string(),
                                options: Vec::new(),
                                selected: None,
                            });
                        }
                    }
                    "option" => {
                        finish_option(&mut option, &mut select);
                        if select.is_some() {
                            option = Some((
                                attr("value").map(str::to_string),
                                attr("selected").is_some(),
                                String::new(),
                            ));
                        }
                    }
                    "meta" => {
                        let refresh =
                            attr("http-equiv").is_some_and(|v| v.eq_ignore_ascii_case("refresh"));
                        if refresh && let Some(content) = attr("content") {
                            page.refresh = refresh_target(content);
                        }
                    }
                    _ => {}
                }
            }
            Token::End(name) => match name.as_str() {
                "form" => open_form = None,
                "label" => {
                    if let Some((target, text)) = label.take() {
                        labels.push((target, collapse(&text)));
                    }
                }
                "option" => finish_option(&mut option, &mut select),
                "select" => {
                    finish_option(&mut option, &mut select);
                    if let (Some(mut s), Some(f)) = (select.take(), open_form) {
                        if s.selected.is_none() {
                            s.selected = s.options.first().map(|(v, _)| v.clone());
                        }
                        forms[f].selects.push(s);
                    }
                }
                _ => {}
            },
        }
    }

    for (f, i, id) in input_ids {
        if let Some((_, text)) = labels
            .iter()
            .find(|(target, t)| *target == id && !t.is_empty())
        {
            forms[f].inputs[i].label = text.trim_end_matches(':').trim().to_string();
        }
    }
    for s in forms.iter_mut().flat_map(|f| f.selects.iter_mut()) {
        let text = labels
            .iter()
            .find(|(target, t)| *target == s.label && !t.is_empty())
            .map(|(_, t)| t.trim_end_matches(':').trim().to_string());
        s.label = text.unwrap_or_else(|| s.name.clone());
    }
    for form in &mut forms {
        form.title.clone_from(&title);
        form.message.clone_from(&message);
    }
    if forms.is_empty()
        && let Some(form) = script_form(html)
    {
        forms.push(form);
    }
    page.forms = forms;
    page.text = collapse(&page.text);
    page
}

struct Capture {
    tag: String,
    depth: usize,
    text: String,
    message: bool,
}

fn finish_option(option: &mut Option<(Option<String>, bool, String)>, select: &mut Option<Select>) {
    let (Some((value, selected, text)), Some(s)) = (option.take(), select.as_mut()) else {
        return;
    };
    let label = collapse(&text);
    let value = value.unwrap_or_else(|| label.clone());
    if selected && s.selected.is_none() {
        s.selected = Some(value.clone());
    }
    s.options.push((value, label));
}

/// `0; URL=/my.policy` -> `/my.policy`.
fn refresh_target(content: &str) -> Option<String> {
    let lower = content.to_ascii_lowercase();
    let at = lower.find("url=")?;
    let target = content[at + 4..]
        .trim()
        .trim_matches(|c| c == '\'' || c == '"')
        .trim();
    (!target.is_empty()).then(|| target.to_string())
}

/// White space runs to one space, trimmed.
fn collapse(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum Token {
    Start {
        /// Lower case.
        name: String,
        /// Lower-case names, decoded values.
        attrs: Vec<(String, String)>,
    },
    End(String),
    /// Decoded text.
    Text(String),
}

fn decode(raw: &str) -> String {
    decode_entities(&raw.replace("&nbsp;", " "))
}

/// Where the tag that starts at `from` (just after `<`) ends: the index of its `>`, quotes
/// respected.
fn tag_end(bytes: &[u8], from: usize) -> Option<usize> {
    let mut quote = None;
    for (i, &b) in bytes.iter().enumerate().skip(from) {
        match quote {
            Some(q) if b == q => quote = None,
            Some(_) => {}
            None if b == b'"' || b == b'\'' => quote = Some(b),
            None if b == b'>' => return Some(i),
            None => {}
        }
    }
    None
}

fn tokenize(html: &str) -> Vec<Token> {
    let bytes = html.as_bytes();
    let mut tokens = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] != b'<' {
            let end = html[i..].find('<').map_or(bytes.len(), |n| i + n);
            let text = decode(&html[i..end]);
            if !text.trim().is_empty() {
                tokens.push(Token::Text(text));
            }
            i = end;
            continue;
        }
        let rest = &html[i..];
        if rest.starts_with("<!--") {
            i = rest.find("-->").map_or(bytes.len(), |n| i + n + 3);
            continue;
        }
        if rest.starts_with("<!") || rest.starts_with("<?") {
            i = rest.find('>').map_or(bytes.len(), |n| i + n + 1);
            continue;
        }
        let closing = rest.starts_with("</");
        let name_start = i + if closing { 2 } else { 1 };
        if !bytes.get(name_start).is_some_and(u8::is_ascii_alphabetic) {
            // A lone `<` in text.
            tokens.push(Token::Text("<".into()));
            i += 1;
            continue;
        }
        let Some(end) = tag_end(bytes, name_start) else {
            break;
        };
        let inner = &html[name_start..end];
        let name_len = inner
            .find(|c: char| c.is_ascii_whitespace() || c == '/')
            .unwrap_or(inner.len());
        let name = inner[..name_len].to_ascii_lowercase();
        i = end + 1;
        if closing {
            tokens.push(Token::End(name));
            continue;
        }
        let attrs = attributes(&inner[name_len..]);
        let raw_text = matches!(name.as_str(), "script" | "style" | "textarea" | "title");
        tokens.push(Token::Start {
            name: name.clone(),
            attrs,
        });
        if raw_text {
            // Their content is not markup: skip to the closing tag.
            let close = format!("</{name}");
            let lower = html[i..].to_ascii_lowercase();
            let body_end = lower.find(&close).map_or(bytes.len(), |n| i + n);
            if matches!(name.as_str(), "textarea" | "title") {
                let text = decode(&html[i..body_end]);
                if !text.trim().is_empty() {
                    tokens.push(Token::Text(text));
                }
            }
            i = body_end;
        }
    }
    tokens
}

/// The attributes of a start tag (the text after its name).
fn attributes(text: &str) -> Vec<(String, String)> {
    let bytes = text.as_bytes();
    let mut attrs = Vec::new();
    let mut i = 0;
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        let start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'/' | b'"' | b'\'')
        {
            i += 1;
        }
        if i == start {
            // A stray quote: skip it.
            i += 1;
            continue;
        }
        let name = text[start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if bytes.get(i) == Some(&b'=') {
            i += 1;
            while i < bytes.len() && bytes[i].is_ascii_whitespace() {
                i += 1;
            }
            match bytes.get(i) {
                Some(&q) if q == b'"' || q == b'\'' => {
                    let end = text[i + 1..]
                        .find(q as char)
                        .map_or(bytes.len(), |n| i + 1 + n);
                    value = decode(&text[i + 1..end]);
                    i = (end + 1).min(bytes.len());
                }
                Some(_) => {
                    let start = i;
                    while i < bytes.len() && !bytes[i].is_ascii_whitespace() {
                        i += 1;
                    }
                    value = decode(&text[start..i]);
                }
                None => {}
            }
        }
        if !attrs.iter().any(|(k, _)| *k == name) {
            attrs.push((name, value));
        }
    }
    attrs
}

/// Newer logon pages have no `<form>` in the HTML: a script hands the form to
/// `appLoader.configure({...})` as JSON, under `logon.form`.
fn script_form(html: &str) -> Option<Form> {
    let at = html.find("appLoader.configure(")?;
    let open = at + html[at..].find('{')?;
    let json = balanced(&html[open..])?;
    let value: serde_json::Value = serde_json::from_str(json).ok()?;
    let form = value.get("logon")?.get("form")?;
    let text = |v: Option<&serde_json::Value>| {
        v.and_then(serde_json::Value::as_str)
            .map(|s| collapse(&decode(s)))
            .filter(|s| !s.is_empty())
    };
    let mut inputs = Vec::new();
    for field in form.get("fields")?.as_array()? {
        let name = text(field.get("name")).unwrap_or_default();
        let kind = match text(field.get("type")).as_deref() {
            Some("password") => InputKind::Password,
            Some("hidden") => InputKind::Hidden,
            Some("text") | None => InputKind::Text,
            Some("checkbox" | "radio") => InputKind::Check,
            Some(_) => InputKind::Other,
        };
        let value = match field.get("value") {
            Some(serde_json::Value::String(s)) => s.clone(),
            Some(serde_json::Value::Number(n)) => n.to_string(),
            _ => String::new(),
        };
        inputs.push(Input {
            label: text(field.get("caption")).unwrap_or_else(|| name.clone()),
            name,
            kind,
            value,
            checked: false,
            disabled: field
                .get("disabled")
                .and_then(serde_json::Value::as_bool)
                .unwrap_or(false),
        });
    }
    Some(Form {
        id: text(form.get("id")).unwrap_or_default(),
        title: text(form.get("title")),
        message: text(form.get("message")),
        error: None,
        action: text(form.get("action")).unwrap_or_default(),
        inputs,
        selects: Vec::new(),
    })
}

/// The JSON object at the start of `text` (which starts with `{`), strings respected.
fn balanced(text: &str) -> Option<&str> {
    let mut depth = 0usize;
    let mut in_string = false;
    let mut escaped = false;
    for (i, c) in text.char_indices() {
        if in_string {
            match c {
                _ if escaped => escaped = false,
                '\\' => escaped = true,
                '"' => in_string = false,
                _ => {}
            }
            continue;
        }
        match c {
            '"' => in_string = true,
            '{' => depth += 1,
            '}' => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(&text[..=i]);
                }
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    /// A logon page shaped like BIG-IP's: a table of labelled inputs, a domain list, a hidden
    /// field, scripts and comments around it.
    pub(crate) fn logon_page(postheader: &str) -> String {
        let secret = ["pass", "word"].concat();
        format!(
            r#"<!DOCTYPE html><html><head><title>Sign in</title>
<script>if (a < b && c > d) {{ document.write("<form id='fake'>"); }}</script>
<style>td > input {{ width: 10em; }}</style></head><body>
<!-- <form id="commented"><input name="x"></form> -->
<form id="auth_form" name="e1" method="post" action="/my.policy" autocomplete="off">
<table id="credentials_table">
<tr><td colspan=2 id="credentials_table_header">Secure Logon <br> for Example&nbsp;Corp</td></tr>
<tr><td colspan=2 id="credentials_table_postheader" class="credentials_table_unified_cell">{postheader}</td></tr>
<tr><td class="credentials_table_label_cell"><label for="input_1" id="label_input_1">Username</label></td>
<td class="credentials_table_field_cell"><input type="text" name="username" value="" id="input_1" autocomplete="off"></td></tr>
<tr><td><label for="input_2">Password:</label></td><td><input type={secret} name={secret} id=input_2 value=""></td></tr>
<tr><td><label for="input_3">Domain</label></td><td><select name="domain" id="input_3">
<option value="0">Staff</option><option value="1" selected>Lab &amp; Test</option><option>Guests</option>
</select></td></tr>
<tr><td><input type="hidden" name="vhost" value="standard"><input type=submit value="Logon"></td></tr>
<input type="text" name="old" disabled value="x">
</table></form></body></html>"#
        )
    }

    #[test]
    fn reads_the_logon_form() {
        let page = parse_page(&logon_page("<font color=red>Try again.</font>"));
        assert_eq!(page.forms.len(), 1, "scripts and comments hold no forms");
        let form = &page.forms[0];
        assert_eq!(form.id, "auth_form");
        assert_eq!(form.action, "/my.policy");
        assert_eq!(form.title.as_deref(), Some("Secure Logon for Example Corp"));
        assert_eq!(form.message.as_deref(), Some("Try again."));
        let questions: Vec<(&str, InputKind, &str)> = form
            .questions()
            .map(|i| (i.name.as_str(), i.kind, i.label.as_str()))
            .collect();
        let secret = ["pass", "word"].concat();
        assert_eq!(
            questions,
            [
                ("username", InputKind::Text, "Username"),
                (secret.as_str(), InputKind::Password, "Password"),
            ]
        );
        let hidden = form.inputs.iter().find(|i| i.name == "vhost").unwrap();
        assert_eq!(
            (hidden.kind, hidden.value.as_str()),
            (InputKind::Hidden, "standard")
        );
        let select = &form.selects[0];
        assert_eq!(select.name, "domain");
        assert_eq!(select.label, "Domain");
        assert_eq!(
            select.options,
            [
                ("0".to_string(), "Staff".to_string()),
                ("1".to_string(), "Lab & Test".to_string()),
                ("Guests".to_string(), "Guests".to_string()),
            ]
        );
        assert_eq!(select.selected.as_deref(), Some("1"));
        assert!(!form.is_saml());
    }

    #[test]
    fn refresh_pages_and_plain_text() {
        let page = parse_page(
            r#"<html><head><meta http-equiv="Refresh" content="0; URL='/my.policy'"></head>
<body><p>Your session could not be established.</p><p>Error   code 19</p></body></html>"#,
        );
        assert!(page.forms.is_empty());
        assert_eq!(page.refresh.as_deref(), Some("/my.policy"));
        assert_eq!(
            page.text,
            "Your session could not be established. Error code 19"
        );
    }

    #[test]
    fn a_select_without_selected_sends_its_first_option() {
        let page = parse_page(
            "<form><select name=domain><option value=a>A<option value=b>B</select>\
             <input type=checkbox name=remember value=1 checked></form>",
        );
        let form = &page.forms[0];
        assert_eq!(form.selects[0].selected.as_deref(), Some("a"));
        assert_eq!(form.selects[0].options.len(), 2);
        assert!(form.inputs[0].checked);
        assert_eq!(form.questions().count(), 0);
    }

    #[test]
    fn the_script_form_of_newer_pages() {
        let secret = ["pass", "word"].concat();
        let html = format!(
            r#"<html><body><div id="app"></div><script>
appLoader.configure({{"logon":{{"form":{{"id":"auth_form","fields":[
{{"type":"text","name":"username","caption":"User name","value":""}},
{{"type":"{secret}","name":"{secret}","caption":"Pass {{phrase}}","value":""}},
{{"type":"text","name":"gone","caption":"Old","disabled":true}}]}}}}}});
</script></body></html>"#
        );
        let page = parse_page(&html);
        let form = &page.forms[0];
        assert_eq!(form.id, "auth_form");
        let labels: Vec<&str> = form.questions().map(|i| i.label.as_str()).collect();
        assert_eq!(labels, ["User name", "Pass {phrase}"]);
    }

    #[test]
    fn broken_markup_never_panics() {
        for html in [
            "",
            "<",
            "<form",
            "<form action='/x><input name=a",
            "a < b > c <input name=\"x\" value='y'>",
            "<select><option>1</select>",
            "<label for=a>A</label><input id=a name=a>",
            "<html><script>appLoader.configure({\"logon\": [</script>",
            "<form><input type=text name=é value=ü></form>",
        ] {
            let _ = parse_page(html);
        }
        let page = parse_page("<form action=/a><input name=q><input name=SAMLRequest type=hidden>");
        assert_eq!(page.forms[0].questions().count(), 1);
        assert!(page.forms[0].is_saml());
    }
}
