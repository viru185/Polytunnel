//! Writing XML: escaping text, and an element read from the server written back unchanged
//! (the `opaque` block the server wants echoed).

use polytunnel_core::xml::Element;

/// Escapes text for element content and attribute values.
pub fn escape(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for c in text.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// The element as XML (its text before its children, which is how the server's opaque
/// blocks are laid out).
pub fn write(element: &Element) -> String {
    let mut out = String::new();
    write_into(element, &mut out);
    out
}

fn write_into(element: &Element, out: &mut String) {
    out.push('<');
    out.push_str(&element.name);
    for (name, value) in &element.attrs {
        out.push_str(&format!(" {name}=\"{}\"", escape(value)));
    }
    out.push('>');
    out.push_str(&escape(&element.text));
    for child in &element.children {
        write_into(child, out);
    }
    out.push_str("</");
    out.push_str(&element.name);
    out.push('>');
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_element_is_written_back() {
        let xml = r#"<opaque is-for="sg"><tunnel-group>A&amp;B</tunnel-group><config-hash>1</config-hash></opaque>"#;
        let element = Element::parse(xml).unwrap();
        assert_eq!(write(&element), xml);
        assert_eq!(escape(r#"<a & "b">"#), "&lt;a &amp; &quot;b&quot;&gt;");
    }
}
