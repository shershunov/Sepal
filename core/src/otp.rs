use totp_rs::{Algorithm, Builder, Secret, Totp};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OtpError {
    #[error("the otpauth URI is not valid")]
    Uri,
    #[error("the secret is not valid Base32")]
    Secret,
}

pub struct Otp {
    totp: Totp,
    issuer: Option<String>,
}

impl Otp {
    /// Reads an `otpauth://totp/` URI or a Base32 secret. A Base32 secret gets the usual
    /// settings: SHA-1, 6 digits and 30 seconds.
    pub fn parse(text: &str) -> Result<Self, OtpError> {
        let text = text.trim();
        let uri = text
            .get(..10)
            .filter(|scheme| scheme.eq_ignore_ascii_case("otpauth://"))
            .and(text.get(10..));
        if let Some(rest) = uri {
            return Self::from_uri(rest).ok_or(OtpError::Uri);
        }
        let compact: Zeroizing<String> = Zeroizing::new(
            text.chars()
                .filter(|character| !character.is_whitespace() && *character != '-')
                .map(|character| character.to_ascii_uppercase())
                .collect(),
        );
        let secret =
            Secret::try_from_base32(compact.trim_end_matches('=')).map_err(|_| OtpError::Secret)?;
        if secret.as_bytes().is_empty() {
            return Err(OtpError::Secret);
        }
        // Many services use secrets of 80 bits. The function `build` of the library rejects a
        // secret of less than 128 bits.
        Ok(Self {
            totp: Builder::new().with_secret(secret).build_noncompliant(),
            issuer: None,
        })
    }

    /// Reads the part of a URI after `otpauth://`: `totp/issuer:account?parameters`. The issuer
    /// in the label and the parameter `issuer` must agree.
    fn from_uri(rest: &str) -> Option<Self> {
        let rest = rest.split('#').next()?;
        let (address, query) = rest.split_once('?').unwrap_or((rest, ""));
        let (kind, label) = address.split_once('/').unwrap_or((address, ""));
        if kind != "totp" {
            return None;
        }
        let (label_issuer, account) = split_label(label.trim_start_matches('/'));
        std::str::from_utf8(&percent_decode(account, false)).ok()?;
        let mut issuer = match label_issuer {
            Some(raw) => Some(String::from_utf8(percent_decode(raw, false).to_vec()).ok()?),
            None => None,
        };
        let mut builder = Builder::new();
        for pair in query.split('&') {
            let (key, value) = pair.split_once('=').unwrap_or((pair, ""));
            let value = form_text(value);
            match form_text(key).as_str() {
                "algorithm" => builder = builder.with_algorithm(value.parse::<Algorithm>().ok()?),
                "digits" => builder = builder.with_digits(value.parse().ok()?),
                "period" => builder = builder.with_step_duration(value.parse().ok()?),
                "secret" => {
                    builder = builder.with_secret(Secret::try_from_base32(value.as_str()).ok()?);
                }
                "issuer" => {
                    if issuer
                        .as_deref()
                        .is_some_and(|known| known != value.as_str())
                    {
                        return None;
                    }
                    issuer = Some(value.to_string());
                }
                _ => {}
            }
        }
        let totp = builder.build_noncompliant();
        // The function `build_noncompliant` accepts a period of zero and more than 9 digits.
        // With these values, the library stops the program when it makes a code. Sepal
        // accepts a period of 1 second or more and 6 to 8 digits. A URI can also give no
        // secret or an empty secret. Sepal rejects it, as it rejects an empty Base32 secret.
        if totp.step() == 0
            || !(6..=8).contains(&totp.digits())
            || totp.secret().as_bytes().is_empty()
        {
            return None;
        }
        Some(Self { totp, issuer })
    }

    pub fn code(&self, unix_time: u64) -> String {
        self.totp.generate(unix_time).to_string()
    }

    /// The validity period of a code in seconds.
    pub fn period(&self) -> u64 {
        self.totp.step().max(1)
    }

    /// The seconds until the next code.
    pub fn remaining(&self, unix_time: u64) -> u64 {
        self.period() - unix_time % self.period()
    }

    pub fn issuer(&self) -> Option<&str> {
        self.issuer.as_deref()
    }
}

/// Splits a label at the first `:` or `%3A`. The parts keep their percent escapes.
fn split_label(label: &str) -> (Option<&str>, &str) {
    let colon = label.find(':').map(|at| (at, 1));
    let escaped = label
        .as_bytes()
        .windows(3)
        .position(|window| window.eq_ignore_ascii_case(b"%3a"))
        .map(|at| (at, 3));
    let Some((at, length)) = [colon, escaped].into_iter().flatten().min() else {
        return (None, label);
    };
    match (label.get(..at), label.get(at + length..)) {
        (Some(issuer), Some(account)) => (Some(issuer), account),
        _ => (None, label),
    }
}

/// Replaces each `%XX` with its byte. A `%` without two hexadecimal digits stays as it is.
fn percent_decode(text: &str, plus_is_space: bool) -> Zeroizing<Vec<u8>> {
    let bytes = text.as_bytes();
    let mut out = Zeroizing::new(Vec::with_capacity(bytes.len()));
    let mut at = 0;
    while let Some(&byte) = bytes.get(at) {
        let escape = (byte == b'%')
            .then(|| bytes.get(at + 1..at + 3).and_then(hex_pair))
            .flatten();
        if let Some(value) = escape {
            out.push(value);
            at += 3;
        } else {
            out.push(if plus_is_space && byte == b'+' {
                b' '
            } else {
                byte
            });
            at += 1;
        }
    }
    out
}

fn hex_pair(pair: &[u8]) -> Option<u8> {
    let &[high, low] = pair else {
        return None;
    };
    let value = char::from(high).to_digit(16)? * 16 + char::from(low).to_digit(16)?;
    u8::try_from(value).ok()
}

/// Decodes a name or a value of the query, where `+` is a space. The value can be the secret.
fn form_text(text: &str) -> Zeroizing<String> {
    Zeroizing::new(String::from_utf8_lossy(&percent_decode(text, true)).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The Base32 form of the secret "12345678901234567890" of RFC 6238.
    const RFC_SECRET: &str = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ";

    #[test]
    fn code_of_a_base32_secret_gives_the_rfc_6238_values() {
        let otp = Otp::parse(&format!(" {} ", RFC_SECRET.to_lowercase())).unwrap();
        assert_eq!(otp.code(59), "287082");
        assert_eq!(otp.code(1_111_111_109), "081804");
        assert_eq!(otp.remaining(59), 1);
    }

    #[test]
    fn code_of_a_uri_uses_its_digits() {
        let uri = format!(
            "otpauth://totp/Example:alice@example.com?secret={RFC_SECRET}&issuer=Example&digits=8"
        );
        let otp = Otp::parse(&uri).unwrap();
        assert_eq!(otp.code(59), "94287082");
        assert_eq!(otp.issuer(), Some("Example"));
    }

    #[test]
    fn code_of_a_uri_uses_its_algorithm_and_period() {
        // The secret "12345678901234567890123456789012" of RFC 6238 for SHA-256.
        let secret = "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQGEZA";
        let uri =
            format!("otpauth://totp/a?secret={secret}&algorithm=sha256&digits=8&period=60#note");
        let otp = Otp::parse(&uri).unwrap();
        assert_eq!(otp.period(), 60);
        assert_eq!(otp.code(119), otp.code(60));
        let uri = format!("otpauth://totp/a?secret={secret}&algorithm=SHA256&digits=8");
        assert_eq!(Otp::parse(&uri).unwrap().code(59), "46119246");
    }

    #[test]
    fn parse_decodes_the_escapes_of_a_uri() {
        let uri = format!(
            "otpauth://totp/My%20Co%3Aalice%40example.com?%73ecret={RFC_SECRET}&issuer=My+Co"
        );
        let otp = Otp::parse(&uri).unwrap();
        assert_eq!(otp.issuer(), Some("My Co"));
        assert_eq!(otp.code(59), "287082");
        let uri = format!("otpauth://totp/a%zz?secret={RFC_SECRET}&issuer=a%2Bb");
        assert_eq!(Otp::parse(&uri).unwrap().issuer(), Some("a+b"));
    }

    #[test]
    fn parse_rejects_a_uri_with_two_different_issuers() {
        for uri in [
            format!("otpauth://totp/A:b?secret={RFC_SECRET}&issuer=B"),
            format!("otpauth://totp/b?secret={RFC_SECRET}&issuer=A&issuer=B"),
        ] {
            assert_eq!(Otp::parse(&uri).err(), Some(OtpError::Uri), "{uri}");
        }
    }

    #[test]
    fn parse_rejects_a_label_that_is_not_utf8() {
        for label in ["%FF:b", "a:%FF"] {
            let uri = format!("otpauth://totp/{label}?secret={RFC_SECRET}");
            assert_eq!(Otp::parse(&uri).err(), Some(OtpError::Uri), "{label}");
        }
    }

    #[test]
    fn parse_rejects_a_uri_that_stops_the_code_calculation() {
        for query in ["period=0", "digits=10", "digits=5"] {
            let uri = format!("otpauth://totp/a?secret={RFC_SECRET}&{query}");
            assert_eq!(Otp::parse(&uri).err(), Some(OtpError::Uri), "{query}");
        }
        for uri in [
            "otpauth://totp/a?secret=&issuer=b",
            "otpauth://totp/a?issuer=b",
        ] {
            assert_eq!(Otp::parse(uri).err(), Some(OtpError::Uri), "{uri}");
        }
        let uri = format!("otpauth://totp/a?secret={RFC_SECRET}&period=1&digits=7");
        assert_eq!(Otp::parse(&uri).unwrap().code(59).len(), 7);
    }

    #[test]
    fn parse_rejects_a_wrong_secret() {
        assert_eq!(Otp::parse("not base32!").err(), Some(OtpError::Secret));
        assert_eq!(Otp::parse("otpauth://hotp/x").err(), Some(OtpError::Uri));
        let uri = format!("otpauth://totp/a?secret={RFC_SECRET}&algorithm=MD5");
        assert_eq!(Otp::parse(&uri).err(), Some(OtpError::Uri));
    }
}
