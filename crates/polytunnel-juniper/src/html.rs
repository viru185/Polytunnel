//! Just enough HTML for the sign-in pages: the forms with their controls, the labels, the
//! role links and the page title. A tolerant scanner, not a full parser: it reads tags and
//! attributes, skips comments, scripts and styles, and never fails.

/// What the scanner found on a page.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Page {
    pub title: Option<String>,
    pub forms: Vec<HtmlForm>,
    /// The links of the role table (`TABLE_SelectRole_1`): (role name, link).
    pub roles: Vec<(String, String)>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct HtmlForm {
    pub name: Option<String>,
    pub id: Option<String>,
    pub action: String,
    /// Lower case; `get` when the form names none.
    pub method: String,
    pub controls: Vec<Control>,
}

impl HtmlForm {
    /// The form's name, else its id.
    pub fn key(&self) -> &str {
        self.name
            .as_deref()
            .filter(|n| !n.is_empty())
            .or(self.id.as_deref())
            .unwrap_or("")
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Control {
    Input {
        /// Lower case; `text` when the input names none.
        kind: String,
        name: String,
        value: String,
        /// Its label (`<label for=...>`), when the page has one.
        label: Option<String>,
        /// Hidden with `style="display: none"`: sent as it is, like a hidden input.
        invisible: bool,
    },
    Select {
        name: String,
        label: Option<String>,
        /// (value, text, selected)
        options: Vec<(String, String, bool)>,
    },
    TextArea {
        name: String,
        text: String,
    },
}

/// Scans `body`.
pub fn parse(body: &str) -> Page {
    let mut scan = Scanner::default();
    scan.run(body);
    // Labels are attached by id after the scan (a label may come before or after its input).
    for (form_index, control_index, id) in std::mem::take(&mut scan.control_ids) {
        let Some((_, text)) = scan.labels.iter().find(|(target, _)| *target == id) else {
            continue;
        };
        if let Some(Control::Input { label, .. } | Control::Select { label, .. }) =
            scan.page.forms[form_index].controls.get_mut(control_index)
        {
            *label = Some(text.clone());
        }
    }
    scan.page
}

#[derive(Default)]
struct Scanner {
    page: Page,
    /// The form being read.
    form: Option<usize>,
    /// The `<select>` being read: (form, control).
    select: Option<(usize, usize)>,
    /// The `<option>` being read: its value (when given) and its text so far.
    option: Option<(Option<String>, String, bool)>,
    /// The `<label for=...>` being read.
    label: Option<(String, String)>,
    labels: Vec<(String, String)>,
    /// (form, control, element id): for attaching labels.
    control_ids: Vec<(usize, usize, String)>,
    /// Inside the role table: its nesting depth.
    roles_depth: usize,
    /// The role link being read: (href, text so far).
    link: Option<(String, String)>,
    title: Option<String>,
}

impl Scanner {
    fn run(&mut self, html: &str) {
        let mut rest = html;
        while let Some(lt) = rest.find('<') {
            self.text(&rest[..lt]);
            rest = &rest[lt..];
            if let Some(after) = rest.strip_prefix("<!--") {
                rest = after.find("-->").map_or("", |end| &after[end + 3..]);
                continue;
            }
            if rest.starts_with("<!") || rest.starts_with("<?") {
                rest = rest.find('>').map_or("", |end| &rest[end + 1..]);
                continue;
            }
            let Some((tag, after)) = read_tag(rest) else {
                // A lone '<' in text.
                self.text("<");
                rest = &rest[1..];
                continue;
            };
            rest = after;
            if tag.closing {
                self.close(&tag.name);
                continue;
            }
            match tag.name.as_str() {
                // Raw text: read up to the closing tag.
                "script" | "style" | "textarea" | "title" => {
                    let (inner, after) = raw_text(rest, &tag.name);
                    rest = after;
                    match tag.name.as_str() {
                        "textarea" => self.textarea(&tag, inner),
                        "title" => {
                            let text = clean(&decode(inner));
                            if self.title.is_none() && !text.is_empty() {
                                self.title = Some(text);
                            }
                        }
                        _ => {}
                    }
                }
                _ => self.open(&tag),
            }
        }
        self.text(rest);
        self.page.title = self.title.take();
    }

    fn text(&mut self, raw: &str) {
        if raw.is_empty() {
            return;
        }
        if let Some((_, text, _)) = &mut self.option {
            text.push_str(raw);
        }
        if let Some((_, text)) = &mut self.label {
            text.push_str(raw);
        }
        if let Some((_, text)) = &mut self.link {
            text.push_str(raw);
        }
    }

    fn open(&mut self, tag: &Tag) {
        match tag.name.as_str() {
            "form" => {
                self.end_select();
                self.page.forms.push(HtmlForm {
                    name: tag.attr("name").map(str::to_string),
                    id: tag.attr("id").map(str::to_string),
                    action: tag.attr("action").unwrap_or("").to_string(),
                    method: tag.attr("method").unwrap_or("get").to_ascii_lowercase(),
                    controls: Vec::new(),
                });
                self.form = Some(self.page.forms.len() - 1);
            }
            "input" => {
                let Some(form) = self.form else { return };
                let Some(name) = tag.attr("name").filter(|n| !n.is_empty()) else {
                    return;
                };
                let style = tag.attr("style").unwrap_or("").to_ascii_lowercase();
                let invisible = style.replace(' ', "").contains("display:none");
                let controls = &mut self.page.forms[form].controls;
                controls.push(Control::Input {
                    kind: tag.attr("type").unwrap_or("text").to_ascii_lowercase(),
                    name: name.to_string(),
                    value: tag.attr("value").unwrap_or("").to_string(),
                    label: None,
                    invisible,
                });
                if let Some(id) = tag.attr("id") {
                    self.control_ids
                        .push((form, controls.len() - 1, id.to_string()));
                }
            }
            "select" => {
                self.end_select();
                let Some(form) = self.form else { return };
                let Some(name) = tag.attr("name").filter(|n| !n.is_empty()) else {
                    return;
                };
                let controls = &mut self.page.forms[form].controls;
                controls.push(Control::Select {
                    name: name.to_string(),
                    label: None,
                    options: Vec::new(),
                });
                let index = controls.len() - 1;
                if let Some(id) = tag.attr("id") {
                    self.control_ids.push((form, index, id.to_string()));
                }
                self.select = Some((form, index));
            }
            "option" => {
                self.end_option();
                if self.select.is_some() {
                    self.option = Some((
                        tag.attr("value").map(str::to_string),
                        String::new(),
                        tag.has("selected"),
                    ));
                }
            }
            "label" => {
                if let Some(target) = tag.attr("for") {
                    self.label = Some((target.to_string(), String::new()));
                }
            }
            "table" => {
                if self.roles_depth > 0 {
                    self.roles_depth += 1;
                } else if tag.attr("id") == Some("TABLE_SelectRole_1") {
                    self.roles_depth = 1;
                }
            }
            "a" if self.roles_depth > 0 => {
                if let Some(href) = tag.attr("href") {
                    self.link = Some((href.to_string(), String::new()));
                }
            }
            _ => {}
        }
    }

    fn close(&mut self, name: &str) {
        match name {
            "form" => {
                self.end_select();
                self.form = None;
            }
            "select" => self.end_select(),
            "option" => self.end_option(),
            "label" => {
                if let Some((target, text)) = self.label.take() {
                    let text = clean(&decode(&text));
                    let text = text.trim_end_matches(':').trim().to_string();
                    if !text.is_empty() {
                        self.labels.push((target, text));
                    }
                }
            }
            "table" if self.roles_depth > 0 => self.roles_depth -= 1,
            "a" => {
                if let Some((href, text)) = self.link.take() {
                    let text = clean(&decode(&text));
                    if !text.is_empty() {
                        self.page.roles.push((text, href));
                    }
                }
            }
            _ => {}
        }
    }

    fn textarea(&mut self, tag: &Tag, inner: &str) {
        let Some(form) = self.form else { return };
        let Some(name) = tag.attr("name").filter(|n| !n.is_empty()) else {
            return;
        };
        self.page.forms[form].controls.push(Control::TextArea {
            name: name.to_string(),
            text: decode(inner).trim().to_string(),
        });
    }

    fn end_option(&mut self) {
        let Some((value, text, selected)) = self.option.take() else {
            return;
        };
        let Some((form, index)) = self.select else {
            return;
        };
        let text = clean(&decode(&text));
        let value = value.unwrap_or_else(|| text.clone());
        if let Some(Control::Select { options, .. }) = self.page.forms[form].controls.get_mut(index)
        {
            options.push((value, text, selected));
        }
    }

    fn end_select(&mut self) {
        self.end_option();
        self.select = None;
    }
}

struct Tag {
    name: String,
    closing: bool,
    /// (lower-case name, decoded value)
    attrs: Vec<(String, Option<String>)>,
}

impl Tag {
    fn attr(&self, name: &str) -> Option<&str> {
        self.attrs
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_deref().unwrap_or(""))
    }

    fn has(&self, name: &str) -> bool {
        self.attrs.iter().any(|(k, _)| k == name)
    }
}

/// Reads one tag at the start of `s` (which starts with `<`); returns it and what follows.
fn read_tag(s: &str) -> Option<(Tag, &str)> {
    let bytes = s.as_bytes();
    let mut i = 1;
    let closing = bytes.get(i) == Some(&b'/');
    if closing {
        i += 1;
    }
    let start = i;
    while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'-') {
        i += 1;
    }
    if i == start {
        return None;
    }
    let name = s[start..i].to_ascii_lowercase();
    let mut attrs = Vec::new();
    loop {
        while i < bytes.len() && (bytes[i].is_ascii_whitespace() || bytes[i] == b'/') {
            i += 1;
        }
        match bytes.get(i) {
            None => {
                return Some((
                    Tag {
                        name,
                        closing,
                        attrs,
                    },
                    "",
                ));
            }
            Some(b'>') => {
                return Some((
                    Tag {
                        name,
                        closing,
                        attrs,
                    },
                    &s[i + 1..],
                ));
            }
            _ => {}
        }
        let key_start = i;
        while i < bytes.len()
            && !bytes[i].is_ascii_whitespace()
            && !matches!(bytes[i], b'=' | b'>' | b'/')
        {
            i += 1;
        }
        let key = s[key_start..i].to_ascii_lowercase();
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        if bytes.get(i) != Some(&b'=') {
            if !key.is_empty() {
                attrs.push((key, None));
            } else {
                i += 1;
            }
            continue;
        }
        i += 1;
        while i < bytes.len() && bytes[i].is_ascii_whitespace() {
            i += 1;
        }
        let value = match bytes.get(i) {
            Some(&quote @ (b'"' | b'\'')) => {
                let from = i + 1;
                let to = s[from..].find(quote as char).map_or(s.len(), |n| from + n);
                i = (to + 1).min(s.len());
                &s[from..to]
            }
            _ => {
                let from = i;
                while i < bytes.len() && !bytes[i].is_ascii_whitespace() && bytes[i] != b'>' {
                    i += 1;
                }
                &s[from..i]
            }
        };
        attrs.push((key, Some(decode(value))));
    }
}

/// The text up to `</name>` (any case), and what follows the closing tag.
fn raw_text<'a>(s: &'a str, name: &str) -> (&'a str, &'a str) {
    let lower = s.to_ascii_lowercase();
    let end = format!("</{name}");
    match lower.find(&end) {
        Some(at) => {
            let after = &s[at..];
            let close = after.find('>').map_or(after.len(), |n| n + 1);
            (&s[..at], &after[close..])
        }
        None => (s, ""),
    }
}

/// Whitespace runs as single spaces, trimmed.
pub(crate) fn clean(text: &str) -> String {
    text.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Decodes character references (`&amp;`, `&#39;`, `&#x2F;`, ...).
pub(crate) fn decode(text: &str) -> String {
    if !text.contains('&') {
        return text.to_string();
    }
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(amp) = rest.find('&') {
        out.push_str(&rest[..amp]);
        rest = &rest[amp..];
        let entity_end = rest[1..]
            .find(|c: char| c == ';' || c == '&' || c.is_whitespace())
            .map(|n| n + 1);
        let decoded = match entity_end {
            Some(end) if rest.as_bytes()[end] == b';' => {
                let name = &rest[1..end];
                let c = match name {
                    "amp" => Some('&'),
                    "lt" => Some('<'),
                    "gt" => Some('>'),
                    "quot" => Some('"'),
                    "apos" => Some('\''),
                    "nbsp" => Some(' '),
                    _ => name
                        .strip_prefix("#x")
                        .or_else(|| name.strip_prefix("#X"))
                        .and_then(|hex| u32::from_str_radix(hex, 16).ok())
                        .or_else(|| name.strip_prefix('#').and_then(|d| d.parse().ok()))
                        .and_then(char::from_u32),
                };
                c.map(|c| (c, end + 1))
            }
            _ => None,
        };
        match decoded {
            Some((c, used)) => {
                out.push(c);
                rest = &rest[used..];
            }
            None => {
                out.push('&');
                rest = &rest[1..];
            }
        }
    }
    out.push_str(rest);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn forms_labels_selects_and_entities() {
        let page = parse(
            r#"<html><head><title>Sign In &amp; more</title>
<script>var x = "<form name='fake'>";</script></head><body>
<!-- <form name="commented"> -->
<form name="frmLogin" action="login.cgi" method=POST autocomplete="off">
<input type="hidden" name="tz_offset" value="">
<label for="user">Username:</label><input type="text" id="user" name="username" value="">
<input type="password" name="pw1">
<input type="text" name="trap" style="display: none;" value="t">
<select name="realm" id="realm"><option value="Users">Users</option>
<option selected>Staff &amp; guests</option></select>
<textarea name="sn-preauth-text">  Be &lt;nice&gt;  </textarea>
<input type="submit" name="btnSubmit" value="Sign In">
</form>
<table id="TABLE_SelectRole_1"><tr><td><a href="login.cgi?role=1">Admins</a></td></tr>
<tr><td><table><tr><td>inner</td></tr></table><a href="login.cgi?role=2"> Staff  role </a></td></tr></table>
<a href="/elsewhere">Not a role</a>
</body></html>"#,
        );
        assert_eq!(page.title.as_deref(), Some("Sign In & more"));
        assert_eq!(page.forms.len(), 1);
        let form = &page.forms[0];
        assert_eq!(form.key(), "frmLogin");
        assert_eq!(form.method, "post");
        assert_eq!(form.action, "login.cgi");
        assert_eq!(form.controls.len(), 7);
        assert!(matches!(
            &form.controls[1],
            Control::Input { name, label: Some(l), .. } if name == "username" && l == "Username"
        ));
        assert!(matches!(
            &form.controls[3],
            Control::Input {
                invisible: true,
                ..
            }
        ));
        let Control::Select { options, .. } = &form.controls[4] else {
            panic!("a select");
        };
        assert_eq!(
            options,
            &vec![
                ("Users".to_string(), "Users".to_string(), false),
                (
                    "Staff & guests".to_string(),
                    "Staff & guests".to_string(),
                    true
                ),
            ]
        );
        assert!(matches!(
            &form.controls[5],
            Control::TextArea { text, .. } if text == "Be <nice>"
        ));
        assert_eq!(
            page.roles,
            vec![
                ("Admins".to_string(), "login.cgi?role=1".to_string()),
                ("Staff role".to_string(), "login.cgi?role=2".to_string()),
            ]
        );
    }

    #[test]
    fn broken_markup_does_not_fail() {
        let page = parse("<form name=x><input name=a value='1'><input name=b value=\"2");
        assert_eq!(page.forms[0].controls.len(), 2);
        assert_eq!(parse("a < b <").forms.len(), 0);
        assert_eq!(decode("&#39;&#x41;&bogus;&"), "'A&bogus;&");
    }
}
