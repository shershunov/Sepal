use totp_rs::{Builder, Secret, Totp};
use zeroize::Zeroizing;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum OtpError {
    #[error("the otpauth URI is not valid")]
    Uri,
    #[error("the secret is not valid Base32")]
    Secret,
}

pub struct Otp(Totp);

impl Otp {
    /// Reads an `otpauth://totp/` URI or a Base32 secret. A Base32 secret gets the usual
    /// settings: SHA-1, 6 digits and 30 seconds.
    pub fn parse(text: &str) -> Result<Self, OtpError> {
        let text = text.trim();
        let is_uri = text
            .get(..10)
            .is_some_and(|scheme| scheme.eq_ignore_ascii_case("otpauth://"));
        if is_uri {
            // Many services use secrets of 80 bits. The function `from_url` of the library
            // rejects a secret of less than 128 bits.
            let totp = Totp::from_url_unchecked(text).map_err(|_| OtpError::Uri)?;
            // The function `from_url_unchecked` accepts a period of zero and more than 9 digits.
            // With these values, the library stops the program when it makes a code. Sepal
            // accepts a period of 1 second or more and 6 to 8 digits. A URI can also give an
            // empty secret. Sepal rejects it, as it rejects an empty Base32 secret.
            if totp.step() == 0
                || !(6..=8).contains(&totp.digits())
                || totp.secret().as_bytes().is_empty()
            {
                return Err(OtpError::Uri);
            }
            return Ok(Self(totp));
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
        // The function `build` has the same limit of 128 bits as `from_url`.
        Ok(Self(
            Builder::new().with_secret(secret).build_noncompliant(),
        ))
    }

    pub fn code(&self, unix_time: u64) -> String {
        self.0.generate(unix_time).to_string()
    }

    /// The validity period of a code in seconds.
    pub fn period(&self) -> u64 {
        self.0.step().max(1)
    }

    /// The seconds until the next code.
    pub fn remaining(&self, unix_time: u64) -> u64 {
        self.period() - unix_time % self.period()
    }

    pub fn issuer(&self) -> Option<&str> {
        self.0.issuer()
    }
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
    fn parse_rejects_a_uri_that_stops_the_code_calculation() {
        for query in ["period=0", "digits=10", "digits=5"] {
            let uri = format!("otpauth://totp/a?secret={RFC_SECRET}&{query}");
            assert_eq!(Otp::parse(&uri).err(), Some(OtpError::Uri), "{query}");
        }
        assert_eq!(
            Otp::parse("otpauth://totp/a?secret=&issuer=b").err(),
            Some(OtpError::Uri)
        );
        let uri = format!("otpauth://totp/a?secret={RFC_SECRET}&period=1&digits=7");
        assert_eq!(Otp::parse(&uri).unwrap().code(59).len(), 7);
    }

    #[test]
    fn parse_rejects_a_wrong_secret() {
        assert_eq!(Otp::parse("not base32!").err(), Some(OtpError::Secret));
        assert_eq!(Otp::parse("otpauth://hotp/x").err(), Some(OtpError::Uri));
    }
}
