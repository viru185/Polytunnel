//! Authenticator codes (RFC 4226 HOTP and RFC 6238 TOTP), so a profile with a saved token
//! fills the server's code question itself. The token's secret lives in the OS keychain
//! (see [`crate::keychain`]); its settings in the profile.

use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, KeyInit, Mac};
use polytunnel_core::Secret;
use polytunnel_core::options::{OtpAlgorithm, OtpKind, OtpToken};
use zeroize::Zeroizing;

/// Why a secret or link can't be used, in words for the codes dialog.
pub const BAD_SECRET: &str = "Use letters A\u{2013}Z and digits 2\u{2013}7";

/// The secret's bytes from its base32 text (spaces, dashes, lowercase and `=` padding are
/// allowed, as authenticator apps show them).
pub fn decode_secret(text: &str) -> Result<Zeroizing<Vec<u8>>, String> {
    let mut bits: u64 = 0;
    let mut count = 0u32;
    let mut out = Zeroizing::new(Vec::new());
    for c in text.chars() {
        let value = match c.to_ascii_uppercase() {
            ' ' | '-' | '=' => continue,
            c @ 'A'..='Z' => c as u64 - 'A' as u64,
            c @ '2'..='7' => c as u64 - '2' as u64 + 26,
            _ => return Err(BAD_SECRET.into()),
        };
        bits = (bits << 5) | value;
        count += 5;
        if count >= 8 {
            count -= 8;
            out.push((bits >> count) as u8);
            bits &= (1 << count) - 1;
        }
    }
    // Ten bytes (80 bits) is the shortest key RFC 4226 allows; shorter is a typo.
    if out.len() < 10 {
        return Err(BAD_SECRET.into());
    }
    Ok(out)
}

/// The secret as it is saved: base32, uppercase, without spaces or padding.
pub fn normalize_secret(text: &str) -> Result<Secret, String> {
    decode_secret(text)?;
    Ok(Secret::new(
        text.chars()
            .filter(|c| !matches!(c, ' ' | '-' | '='))
            .map(|c| c.to_ascii_uppercase())
            .collect::<String>(),
    ))
}

/// An `otpauth://totp/...?secret=...` or `otpauth://hotp/...` link (what a QR code holds):
/// the secret, and the token's settings.
pub fn parse_link(link: &str) -> Result<(Secret, OtpToken), String> {
    let rest = link
        .trim()
        .strip_prefix("otpauth://")
        .ok_or("not an otpauth:// link")?;
    let (kind, rest) = rest.split_once('/').ok_or("not an otpauth:// link")?;
    let mut token = OtpToken {
        kind: match kind.to_ascii_lowercase().as_str() {
            "totp" => OtpKind::Totp,
            "hotp" => OtpKind::Hotp,
            _ => return Err(format!("unknown token type '{kind}'")),
        },
        ..OtpToken::default()
    };
    let query = rest.split_once('?').map(|(_, q)| q).unwrap_or_default();
    let mut secret = None;
    for pair in query.split('&') {
        let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
        let value = percent_decode(value);
        match key.to_ascii_lowercase().as_str() {
            "secret" => secret = Some(normalize_secret(&value)?),
            "algorithm" => {
                token.algorithm = match value.to_ascii_uppercase().as_str() {
                    "SHA1" => OtpAlgorithm::Sha1,
                    "SHA256" => OtpAlgorithm::Sha256,
                    "SHA512" => OtpAlgorithm::Sha512,
                    _ => return Err(format!("unknown algorithm '{value}'")),
                }
            }
            "digits" => token.digits = value.parse().map_err(|_| "digits is not a number")?,
            "period" => token.period = value.parse().map_err(|_| "period is not a number")?,
            "counter" => token.counter = value.parse().map_err(|_| "counter is not a number")?,
            _ => {}
        }
    }
    token.check()?;
    Ok((secret.ok_or("the link has no secret")?, token))
}

fn percent_decode(text: &str) -> String {
    let bytes = text.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        let hex = |b: u8| (b as char).to_digit(16);
        match bytes[i] {
            b'%' if i + 2 < bytes.len() => match (hex(bytes[i + 1]), hex(bytes[i + 2])) {
                (Some(high), Some(low)) => {
                    out.push((high * 16 + low) as u8);
                    i += 3;
                    continue;
                }
                _ => out.push(b'%'),
            },
            b'+' => out.push(b' '),
            b => out.push(b),
        }
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

fn mac<M: Mac + KeyInit>(key: &[u8], counter: u64) -> Vec<u8> {
    let mut mac = <M as KeyInit>::new_from_slice(key).expect("HMAC takes any key length");
    mac.update(&counter.to_be_bytes());
    mac.finalize().into_bytes().to_vec()
}

/// The RFC 4226 code for `counter`.
pub fn hotp(key: &[u8], counter: u64, digits: u8, algorithm: OtpAlgorithm) -> String {
    let hash = match algorithm {
        OtpAlgorithm::Sha1 => mac::<Hmac<sha1::Sha1>>(key, counter),
        OtpAlgorithm::Sha256 => mac::<Hmac<sha2::Sha256>>(key, counter),
        OtpAlgorithm::Sha512 => mac::<Hmac<sha2::Sha512>>(key, counter),
    };
    let offset = (hash[hash.len() - 1] & 0x0f) as usize;
    let value = u32::from_be_bytes([
        hash[offset] & 0x7f,
        hash[offset + 1],
        hash[offset + 2],
        hash[offset + 3],
    ]);
    let digits = u32::from(digits.clamp(6, 8));
    format!(
        "{:0width$}",
        value % 10u32.pow(digits),
        width = digits as usize
    )
}

/// The RFC 6238 code at `unix_time`.
pub fn totp(key: &[u8], unix_time: u64, token: &OtpToken) -> String {
    let period = u64::from(token.period.max(1));
    hotp(key, unix_time / period, token.digits, token.algorithm)
}

fn now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_secs())
}

/// The code to send now. For a counter-based token, the code for its current counter (the
/// caller saves `counter + 1` after using it).
pub fn code_now(secret: &Secret, token: &OtpToken) -> Result<String, String> {
    let key = decode_secret(secret.expose())?;
    Ok(match token.kind {
        OtpKind::Totp => totp(&key, now(), token),
        OtpKind::Hotp => hotp(&key, token.counter, token.digits, token.algorithm),
    })
}

/// Seconds until a time-based code changes.
pub fn seconds_left(token: &OtpToken) -> u64 {
    let period = u64::from(token.period.max(1));
    period - now() % period
}

#[cfg(test)]
mod tests {
    use super::*;

    const RFC_KEY: &[u8] = b"12345678901234567890";

    /// Base32 (RFC 4648, no padding), so the tests' secrets are made from `RFC_KEY` at run
    /// time rather than written out.
    fn base32(bytes: &[u8]) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
        let mut out = String::new();
        let (mut buffer, mut bits) = (0u32, 0);
        for &b in bytes {
            buffer = (buffer << 8) | u32::from(b);
            bits += 8;
            while bits >= 5 {
                bits -= 5;
                out.push(ALPHABET[((buffer >> bits) & 31) as usize] as char);
            }
        }
        if bits > 0 {
            out.push(ALPHABET[((buffer << (5 - bits)) & 31) as usize] as char);
        }
        out
    }

    #[test]
    fn rfc_4226_codes() {
        let expected = [
            "755224", "287082", "359152", "969429", "338314", "254676", "287922", "162583",
            "399871", "520489",
        ];
        for (counter, code) in expected.iter().enumerate() {
            assert_eq!(hotp(RFC_KEY, counter as u64, 6, OtpAlgorithm::Sha1), *code);
        }
    }

    #[test]
    fn rfc_6238_codes() {
        let sha256_key = b"12345678901234567890123456789012";
        let sha512_key = b"1234567890123456789012345678901234567890123456789012345678901234";
        let token = |algorithm| OtpToken {
            digits: 8,
            algorithm,
            ..OtpToken::default()
        };
        for (time, sha1, sha256, sha512) in [
            (59, "94287082", "46119246", "90693936"),
            (1_111_111_109, "07081804", "68084774", "25091201"),
            (2_000_000_000, "69279037", "90698825", "38618901"),
        ] {
            assert_eq!(totp(RFC_KEY, time, &token(OtpAlgorithm::Sha1)), sha1);
            assert_eq!(totp(sha256_key, time, &token(OtpAlgorithm::Sha256)), sha256);
            assert_eq!(totp(sha512_key, time, &token(OtpAlgorithm::Sha512)), sha512);
        }
    }

    #[test]
    fn secrets_as_apps_show_them() {
        let b32 = base32(RFC_KEY);
        let b32 = b32.as_str();
        assert_eq!(&decode_secret(b32).unwrap()[..], RFC_KEY);
        let spaced = b32
            .as_bytes()
            .chunks(4)
            .map(|c| std::str::from_utf8(c).unwrap().to_ascii_lowercase())
            .collect::<Vec<_>>();
        assert_eq!(&decode_secret(&spaced.join(" ")).unwrap()[..], RFC_KEY);
        assert_eq!(normalize_secret(&spaced.join("-")).unwrap().expose(), b32);
        assert_eq!(
            decode_secret(&format!("{}1", &b32[..8])).unwrap_err(),
            BAD_SECRET
        );
        assert!(decode_secret(&b32[..8]).is_err(), "too short");
    }

    #[test]
    fn otpauth_links() {
        let key = base32(RFC_KEY);
        let (secret, token) = parse_link(&format!(
            "otpauth://totp/Example%20VPN:a.user?secret={key}\
             &issuer=Example&algorithm=SHA256&digits=8&period=60"
        ))
        .unwrap();
        assert_eq!(secret.expose(), key);
        assert_eq!(token.kind, OtpKind::Totp);
        assert_eq!(token.algorithm, OtpAlgorithm::Sha256);
        assert_eq!((token.digits, token.period), (8, 60));
        let (_, token) = parse_link(&format!("otpauth://hotp/x?secret={key}&counter=7")).unwrap();
        assert_eq!((token.kind, token.counter), (OtpKind::Hotp, 7));
        assert_eq!(
            code_now(&Secret::new(key.clone()), &token).unwrap(),
            "162583"
        );
        assert!(parse_link("otpauth://totp/x?issuer=y").is_err());
        assert!(parse_link(&format!("otpauth://totp/x?secret={key}&digits=12")).is_err());
        assert!(parse_link("https://example.test/").is_err());
        assert_eq!(percent_decode("a%3Ab+c%"), "a:b c%");
    }
}
