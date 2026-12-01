use zeroize::Zeroizing;

/// The limits of the password length in characters. The message of `GeneratorError::Length`
/// gives the same numbers.
pub const MIN_LENGTH: usize = 4;
pub const MAX_LENGTH: usize = 128;

const LOWERCASE: &str = "abcdefghijklmnopqrstuvwxyz";
const UPPERCASE: &str = "ABCDEFGHIJKLMNOPQRSTUVWXYZ";
const DIGITS: &str = "0123456789";
const SYMBOLS: &str = "!#$%&()*+,-./:;<=>?@[]^_{|}~";
const SIMILAR: &str = "Il1O0o|";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Options {
    pub length: usize,
    pub lowercase: bool,
    pub uppercase: bool,
    pub digits: bool,
    pub symbols: bool,
    pub avoid_similar: bool,
}

impl Default for Options {
    fn default() -> Self {
        Self {
            length: 20,
            lowercase: true,
            uppercase: true,
            digits: true,
            symbols: true,
            avoid_similar: false,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum GeneratorError {
    #[error("no character set is selected")]
    NoCharacters,
    #[error("the length must be from 4 to 128 and at least the number of character sets")]
    Length,
    #[error("the random number generator of the system failed")]
    Random,
}

impl Options {
    fn sets(&self) -> Vec<Vec<char>> {
        [
            (self.lowercase, LOWERCASE),
            (self.uppercase, UPPERCASE),
            (self.digits, DIGITS),
            (self.symbols, SYMBOLS),
        ]
        .into_iter()
        .filter(|(selected, _)| *selected)
        .map(|(_, set)| {
            set.chars()
                .filter(|character| !self.avoid_similar || !SIMILAR.contains(*character))
                .collect()
        })
        .collect()
    }

    /// Returns the entropy of a password in bits. The rule "one character of each set" removes
    /// less than one bit for each set. The result does not include this decrease.
    pub fn entropy_bits(&self) -> f64 {
        let pool: usize = self.sets().iter().map(Vec::len).sum();
        let pool = u32::try_from(pool).unwrap_or(1).max(1);
        let length = u32::try_from(self.length).unwrap_or(0);
        f64::from(length) * f64::from(pool).log2()
    }
}

/// Returns a random index below `bound`. Rejection sampling keeps each index equally likely.
fn uniform(bound: usize) -> Result<usize, GeneratorError> {
    let bound = u32::try_from(bound).map_err(|_| GeneratorError::NoCharacters)?;
    if bound == 0 {
        return Err(GeneratorError::NoCharacters);
    }
    let limit = u32::MAX - u32::MAX % bound;
    loop {
        let value = getrandom::u32().map_err(|_| GeneratorError::Random)?;
        if value < limit {
            return usize::try_from(value % bound).map_err(|_| GeneratorError::Random);
        }
    }
}

/// Returns a password with at least one character of each selected set.
pub fn generate(options: &Options) -> Result<Zeroizing<String>, GeneratorError> {
    let sets = options.sets();
    if sets.is_empty() {
        return Err(GeneratorError::NoCharacters);
    }
    if !(MIN_LENGTH..=MAX_LENGTH).contains(&options.length) || options.length < sets.len() {
        return Err(GeneratorError::Length);
    }
    let pool: Vec<char> = sets.concat();
    loop {
        let mut password = Zeroizing::new(String::with_capacity(options.length));
        for _ in 0..options.length {
            let character = pool
                .get(uniform(pool.len())?)
                .copied()
                .ok_or(GeneratorError::Random)?;
            password.push(character);
        }
        let complete = sets
            .iter()
            .all(|set| password.chars().any(|character| set.contains(&character)));
        if complete {
            return Ok(password);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generate_uses_each_selected_set() {
        let options = Options {
            length: 4,
            ..Options::default()
        };
        for _ in 0..200 {
            let password = generate(&options).unwrap();
            assert_eq!(password.len(), 4);
            assert!(
                password
                    .chars()
                    .any(|character| character.is_ascii_lowercase())
            );
            assert!(
                password
                    .chars()
                    .any(|character| character.is_ascii_uppercase())
            );
            assert!(password.chars().any(|character| character.is_ascii_digit()));
            assert!(
                password
                    .chars()
                    .any(|character| SYMBOLS.contains(character))
            );
        }
    }

    #[test]
    fn generate_avoids_similar_characters() {
        let options = Options {
            length: 128,
            avoid_similar: true,
            ..Options::default()
        };
        let password = generate(&options).unwrap();
        assert!(
            !password
                .chars()
                .any(|character| SIMILAR.contains(character))
        );
    }

    #[test]
    fn generate_rejects_wrong_options() {
        let none = Options {
            lowercase: false,
            uppercase: false,
            digits: false,
            symbols: false,
            ..Options::default()
        };
        assert_eq!(generate(&none).err(), Some(GeneratorError::NoCharacters));
        let short = Options {
            length: 3,
            ..Options::default()
        };
        assert_eq!(generate(&short).err(), Some(GeneratorError::Length));
    }

    #[test]
    fn entropy_of_the_default_options() {
        let bits = Options::default().entropy_bits();
        assert!((bits - 20.0 * 90_f64.log2()).abs() < 1e-9);
    }
}
