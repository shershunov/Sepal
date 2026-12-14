use std::collections::HashMap;
use std::sync::OnceLock;

use zeroize::Zeroizing;

/// One common password on each line, the most common first.
const COMMON: &str = include_str!("../data/common-passwords.txt");

/// The lower limit of each level, as a decimal logarithm of the guesses. The limits assume an
/// attacker who makes about 10^4 guesses per second against the Argon2id cost of a vault. Then
/// 10^12 guesses take about 3 years, and 10^16 guesses take about 30 000 years.
const FAIR_FROM: f64 = 12.0;
const GOOD_FROM: f64 = 14.0;
const STRONG_FROM: f64 = 16.0;

/// The estimate reads at most this number of characters. Each further character adds one digit to
/// the number of guesses.
const MAX_CHARS: usize = 64;
const MIN_WORD: usize = 3;
const MIN_KEY_RUN: usize = 4;
/// The number of character keys on a keyboard.
const KEY_COUNT: f64 = 47.0;
const REFERENCE_YEAR: u32 = 2026;
/// An attacker tries at least this number of years around the reference year.
const MIN_YEAR_SPACE: u32 = 20;
/// The lower limit of the guesses for a part, as a decimal logarithm. The limit applies to a part
/// of 2 or more characters that is not the whole password.
const MIN_PART_LOG10: f64 = 1.7;
/// With `count` parts, the estimate adds `10^(4 * (count - 1))` guesses. The attacker also tries
/// the patterns in other orders and combinations.
const PART_STEP_LOG10: f64 = 4.0;

const SEPARATORS: [char; 5] = ['/', '.', '-', '_', ' '];

/// A character that a person types in place of a letter, and that letter. A `1` or a `|` can be
/// an `i` or an `l`, so the estimate tries the two.
const L33T: [(char, char); 18] = [
    ('4', 'a'),
    ('@', 'a'),
    ('8', 'b'),
    ('(', 'c'),
    ('{', 'c'),
    ('[', 'c'),
    ('<', 'c'),
    ('3', 'e'),
    ('6', 'g'),
    ('9', 'g'),
    ('!', 'i'),
    ('0', 'o'),
    ('$', 's'),
    ('5', 's'),
    ('7', 't'),
    ('+', 't'),
    ('%', 'x'),
    ('2', 'z'),
];

/// The rows and the columns of the American keyboard layout without Shift.
const KEY_LINES: [&str; 14] = [
    "`1234567890-=",
    "qwertyuiop[]\\",
    "asdfghjkl;'",
    "zxcvbnm,./",
    "1qaz",
    "2wsx",
    "3edc",
    "4rfv",
    "5tgb",
    "6yhn",
    "7ujm",
    "8ik,",
    "9ol.",
    "0p;/",
];

/// A character that needs Shift, and the character of the same key. The pairs are for the
/// American layout.
const SHIFTED: [(char, char); 21] = [
    ('~', '`'),
    ('!', '1'),
    ('@', '2'),
    ('#', '3'),
    ('$', '4'),
    ('%', '5'),
    ('^', '6'),
    ('&', '7'),
    ('*', '8'),
    ('(', '9'),
    (')', '0'),
    ('_', '-'),
    ('+', '='),
    ('{', '['),
    ('}', ']'),
    ('|', '\\'),
    (':', ';'),
    ('"', '\''),
    ('<', ','),
    ('>', '.'),
    ('?', '/'),
];

/// The strength of a password against an attacker with a copy of the vault file.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum Level {
    Weak,
    Fair,
    Good,
    Strong,
}

/// The pattern of the longest guessable part of a password.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Weakness {
    /// The whole password is in the list of common passwords. The estimate also finds it in another
    /// letter case, reversed or with l33t characters.
    CommonPassword,
    /// A part is a common password, a common word or a name.
    CommonWord,
    /// A part is a word of the context, for example the vault name.
    ContextWord,
    Sequence,
    Repeat,
    KeyboardRow,
    Date,
    /// The password has no known pattern, but it is too short for its characters.
    Short,
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub struct Estimate {
    pub guesses_log10: f64,
    pub level: Level,
    /// `None` for a strong password.
    pub weakness: Option<Weakness>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Kind {
    Common,
    Context,
    Sequence,
    Repeat,
    Keyboard,
    Date,
    Bruteforce,
}

/// Characters `start..end` of the password, with the decimal logarithm of their guesses.
#[derive(Clone, Copy, Debug)]
struct Part {
    start: usize,
    end: usize,
    log10: f64,
    kind: Kind,
}

struct CommonList {
    ranks: HashMap<&'static str, u32>,
    longest: usize,
}

struct Words<'a> {
    common: &'a HashMap<&'static str, u32>,
    context: &'a [String],
    longest: usize,
}

impl Words<'_> {
    /// A context word has the rank 1: an attacker tries it first.
    fn rank(&self, word: &str) -> Option<(f64, Kind)> {
        if self.context.iter().any(|known| known == word) {
            return Some((1.0, Kind::Context));
        }
        self.common
            .get(word)
            .map(|rank| (f64::from(*rank), Kind::Common))
    }
}

fn common() -> &'static CommonList {
    static LIST: OnceLock<CommonList> = OnceLock::new();
    LIST.get_or_init(|| {
        let ranks: HashMap<&'static str, u32> = COMMON
            .lines()
            .filter(|line| !line.is_empty())
            .zip(1_u32..)
            .collect();
        let longest = ranks
            .keys()
            .map(|word| word.len())
            .max()
            .unwrap_or(MIN_WORD);
        CommonList { ranks, longest }
    })
}

/// Estimates the number of guesses that an attacker needs for `password`. `context` holds texts
/// that an attacker knows, for example the vault name. An attacker who knows more patterns can need
/// fewer guesses.
pub fn estimate(password: &str, context: &[&str]) -> Estimate {
    let chars: Zeroizing<Vec<char>> = Zeroizing::new(password.chars().take(MAX_CHARS).collect());
    if chars.is_empty() {
        return Estimate {
            guesses_log10: 0.0,
            level: Level::Weak,
            weakness: Some(Weakness::Short),
        };
    }
    let extra = password.chars().count().saturating_sub(MAX_CHARS);
    let lower: Zeroizing<Vec<char>> = Zeroizing::new(
        chars
            .iter()
            .map(|c| c.to_lowercase().next().unwrap_or(*c))
            .collect(),
    );
    let context = context_words(context);
    let list = common();
    let words = Words {
        common: &list.ranks,
        context: &context,
        longest: context
            .iter()
            .map(|word| word.chars().count())
            .fold(list.longest, usize::max),
    };
    let parts = all_parts(&chars, &lower, &words);
    let (log10, chosen) = cheapest(&parts, chars.len());
    let guesses_log10 = log10 + to_f64(extra);
    let level = level_of(guesses_log10);
    let weakness = (level != Level::Strong).then(|| weakness_of(&chosen, chars.len()));
    Estimate {
        guesses_log10,
        level,
        weakness,
    }
}

fn level_of(log10: f64) -> Level {
    if log10 >= STRONG_FROM {
        Level::Strong
    } else if log10 >= GOOD_FROM {
        Level::Good
    } else if log10 >= FAIR_FROM {
        Level::Fair
    } else {
        Level::Weak
    }
}

fn context_words(context: &[&str]) -> Vec<String> {
    context
        .iter()
        .flat_map(|text| text.split(|c: char| !c.is_alphanumeric()))
        .map(str::to_lowercase)
        .filter(|word| word.chars().count() >= MIN_WORD)
        .collect()
}

fn all_parts(chars: &[char], lower: &[char], words: &Words<'_>) -> Vec<Part> {
    let mut parts = Vec::new();
    // The buffer holds parts of the password. It never grows, so no copy stays in freed memory.
    let mut buffer = Zeroizing::new(String::with_capacity(4 * words.longest.max(MAX_CHARS)));
    dictionary_parts(chars, lower, words, &mut buffer, &mut parts);
    sequence_parts(lower, &mut parts);
    repeat_parts(chars, words, &mut buffer, &mut parts);
    keyboard_parts(chars, &mut parts);
    date_parts(chars, &mut parts);
    bruteforce_parts(chars, &mut parts);
    parts
}

fn lookup(
    word: impl Iterator<Item = char>,
    buffer: &mut String,
    words: &Words<'_>,
) -> Option<(f64, Kind)> {
    buffer.clear();
    buffer.extend(word);
    words.rank(buffer)
}

fn dictionary_parts(
    chars: &[char],
    lower: &[char],
    words: &Words<'_>,
    buffer: &mut String,
    parts: &mut Vec<Part>,
) {
    for start in 0..lower.len() {
        let last = lower.len().min(start + words.longest);
        for end in start + MIN_WORD..=last {
            let (Some(original), Some(word)) = (chars.get(start..end), lower.get(start..end))
            else {
                continue;
            };
            let case = case_variations(original);
            let mut add = |found: Option<(f64, Kind)>, factor: f64| {
                if let Some((rank, kind)) = found {
                    let log10 = (rank * case * factor).log10();
                    parts.push(Part {
                        start,
                        end,
                        log10,
                        kind,
                    });
                }
            };
            add(lookup(word.iter().copied(), buffer, words), 1.0);
            add(lookup(word.iter().rev().copied(), buffer, words), 2.0);
            for one in ['i', 'l'] {
                let kinds = l33t_kinds(word, one);
                if kinds > 0 {
                    let plain = word.iter().map(|c| unleet(*c, one).unwrap_or(*c));
                    add(lookup(plain, buffer, words), 2_f64.powi(kinds));
                }
            }
        }
    }
}

fn unleet(c: char, one: char) -> Option<char> {
    if c == '1' || c == '|' {
        return Some(one);
    }
    L33T.iter()
        .find(|(typed, _)| *typed == c)
        .map(|(_, letter)| *letter)
}

/// The number of different substitutions in the word. The variant for `l` differs from the variant
/// for `i` only for `1` and `|`. Thus the variant for `l` counts only if the word has one of them.
fn l33t_kinds(word: &[char], one: char) -> i32 {
    if one == 'l' && !word.iter().any(|c| *c == '1' || *c == '|') {
        return 0;
    }
    let mut seen: Vec<char> = Vec::new();
    for c in word {
        if unleet(*c, one).is_some() && !seen.contains(c) {
            seen.push(*c);
        }
    }
    i32::try_from(seen.len()).unwrap_or(i32::MAX)
}

/// The number of ways to write the word with its pattern of capital letters.
fn case_variations(word: &[char]) -> f64 {
    let upper = word.iter().filter(|c| c.is_uppercase()).count();
    let lower = word.iter().filter(|c| c.is_lowercase()).count();
    if upper == 0 {
        return 1.0;
    }
    let first_only = upper == 1 && word.first().is_some_and(|c| c.is_uppercase());
    let last_only = upper == 1 && word.last().is_some_and(|c| c.is_uppercase());
    if lower == 0 || first_only || last_only {
        return 2.0;
    }
    (1..=upper.min(lower))
        .map(|chosen| binomial(upper + lower, chosen))
        .sum()
}

fn binomial(total: usize, chosen: usize) -> f64 {
    (1..=chosen).fold(1.0, |value, step| {
        value * to_f64(total + 1 - step) / to_f64(step)
    })
}

fn to_f64(value: usize) -> f64 {
    f64::from(u32::try_from(value).unwrap_or(u32::MAX))
}

fn same_class(first: char, second: char) -> bool {
    (first.is_ascii_lowercase() && second.is_ascii_lowercase())
        || (first.is_ascii_digit() && second.is_ascii_digit())
}

fn step(first: char, second: char) -> i64 {
    i64::from(u32::from(second)) - i64::from(u32::from(first))
}

/// Finds runs of letters or digits with the same step of 1 or 2. Examples are `abc` and `8642`.
fn sequence_parts(lower: &[char], parts: &mut Vec<Part>) {
    let mut start = 0;
    while let (Some(&first), Some(&second)) = (lower.get(start), lower.get(start + 1)) {
        let delta = step(first, second);
        let mut end = start + 2;
        if same_class(first, second) && (1..=2).contains(&delta.abs()) {
            while let (Some(&previous), Some(&next)) = (lower.get(end - 1), lower.get(end)) {
                if !same_class(previous, next) || step(previous, next) != delta {
                    break;
                }
                end += 1;
            }
        }
        if end - start >= MIN_WORD {
            let base = if matches!(first, 'a' | 'z' | '0' | '1' | '9') {
                4.0
            } else if first.is_ascii_digit() {
                10.0
            } else {
                26.0
            };
            let direction = if delta < 0 { 2.0 } else { 1.0 };
            parts.push(Part {
                start,
                end,
                log10: (base * to_f64(end - start) * direction).log10(),
                kind: Kind::Sequence,
            });
            start = end - 1;
        } else {
            start += 1;
        }
    }
}

/// Finds a character or a block that repeats, for example `aaa` or `abcabc`.
fn repeat_parts(chars: &[char], words: &Words<'_>, buffer: &mut String, parts: &mut Vec<Part>) {
    for start in 0..chars.len() {
        for unit in 1..=(chars.len() - start) / 2 {
            let Some(pattern) = chars.get(start..start + unit) else {
                break;
            };
            let mut count = 1;
            while chars.get(start + count * unit..start + (count + 1) * unit) == Some(pattern) {
                count += 1;
            }
            let enough = if unit == 1 { count >= 3 } else { count >= 2 };
            if enough {
                let base = unit_guesses(pattern, words, buffer);
                parts.push(Part {
                    start,
                    end: start + count * unit,
                    log10: (base * to_f64(count)).log10(),
                    kind: Kind::Repeat,
                });
            }
        }
    }
}

fn unit_guesses(unit: &[char], words: &Words<'_>, buffer: &mut String) -> f64 {
    let brute = bruteforce(unit);
    let lower = unit.iter().map(|c| c.to_lowercase().next().unwrap_or(*c));
    lookup(lower, buffer, words)
        .map_or(brute, |(rank, _)| rank.min(brute))
        .max(10.0)
}

fn unshift(c: char) -> char {
    SHIFTED
        .iter()
        .find(|(shifted, _)| *shifted == c)
        .map_or_else(|| c.to_ascii_lowercase(), |(_, plain)| *plain)
}

/// Finds runs of at least `MIN_KEY_RUN` neighbor keys in one row or column. A run goes in one
/// direction.
fn keyboard_parts(chars: &[char], parts: &mut Vec<Part>) {
    let keys: Zeroizing<Vec<char>> = Zeroizing::new(chars.iter().map(|c| unshift(*c)).collect());
    for line in KEY_LINES {
        let line: Vec<char> = line.chars().collect();
        let place = |c: Option<&char>| {
            c.and_then(|c| line.iter().position(|key| key == c))
                .and_then(|place| i64::try_from(place).ok())
        };
        let mut start = 0;
        while start < keys.len() {
            let mut end = start + 1;
            let mut direction = None;
            while let (Some(previous), Some(next)) =
                (place(keys.get(end - 1)), place(keys.get(end)))
            {
                let delta = next - previous;
                if delta.abs() != 1 || direction.is_some_and(|known| known != delta) {
                    break;
                }
                direction = Some(delta);
                end += 1;
            }
            if end - start >= MIN_KEY_RUN {
                let shifted = chars
                    .get(start..end)
                    .is_some_and(|run| run.iter().any(|c| unshift(*c) != *c));
                let shift = if shifted { 2.0 } else { 1.0 };
                parts.push(Part {
                    start,
                    end,
                    log10: (KEY_COUNT * to_f64(end - start) * 2.0 * shift).log10(),
                    kind: Kind::Keyboard,
                });
                start = end - 1;
            } else {
                start += 1;
            }
        }
    }
}

fn date_parts(chars: &[char], parts: &mut Vec<Part>) {
    for start in 0..chars.len() {
        for len in 4..=10 {
            let Some(part) = chars.get(start..start + len) else {
                break;
            };
            if let Some(guesses) = date_guesses(part) {
                parts.push(Part {
                    start,
                    end: start + len,
                    log10: guesses.log10(),
                    kind: Kind::Date,
                });
            }
        }
    }
}

fn number(digits: &[char]) -> Option<u32> {
    digits
        .iter()
        .try_fold(0_u32, |value, c| Some(value * 10 + c.to_digit(10)?))
}

fn year_space(year: u32) -> f64 {
    f64::from(year.abs_diff(REFERENCE_YEAR).max(MIN_YEAR_SPACE))
}

fn full_year(digits: &[char]) -> Option<u32> {
    if digits.len() != 4 {
        return None;
    }
    number(digits).filter(|year| (1900..=2099).contains(year))
}

fn in_range(digits: &[char], range: std::ops::RangeInclusive<u32>) -> bool {
    (1..=2).contains(&digits.len()) && number(digits).is_some_and(|value| range.contains(&value))
}

/// Returns the guesses for the year of a date. A year of 4 digits gives `year_space`. A year of
/// 2 digits gives 100.
fn date_year_space(digits: &[char]) -> Option<f64> {
    match digits.len() {
        2 => number(digits).map(|_| 100.0),
        4 => full_year(digits).map(year_space),
        _ => None,
    }
}

/// Returns the guesses for a year or a date. Returns `None` if `part` is not a year or a date.
fn date_guesses(part: &[char]) -> Option<f64> {
    if let Some(year) = full_year(part) {
        return Some(year_space(year));
    }
    let (groups, separated) = date_groups(part)?;
    let [first, second, third] = groups;
    let day_month = in_range(first, 1..=31) && in_range(second, 1..=12);
    let month_day = in_range(first, 1..=12) && in_range(second, 1..=31);
    let year_last = (day_month || month_day)
        .then(|| date_year_space(third))
        .flatten();
    let year_first = (in_range(second, 1..=12) && in_range(third, 1..=31))
        .then(|| full_year(first).map(year_space))
        .flatten();
    let years = year_last.or(year_first)?;
    Some(365.0 * years * if separated { 4.0 } else { 1.0 })
}

/// Splits a date into three groups of digits. A date has two equal separators or none. Without
/// separators, it has 6 or 8 digits.
fn date_groups(part: &[char]) -> Option<([&[char]; 3], bool)> {
    let separators: Vec<(usize, char)> = part
        .iter()
        .enumerate()
        .filter(|(_, c)| !c.is_ascii_digit())
        .map(|(place, c)| (place, *c))
        .collect();
    match separators.as_slice() {
        [] => {
            let (first, second) = match part.len() {
                6 => (2, 4),
                8 if full_year(part.get(..4)?).is_some() => (4, 6),
                8 => (2, 4),
                _ => return None,
            };
            Some((
                [
                    part.get(..first)?,
                    part.get(first..second)?,
                    part.get(second..)?,
                ],
                false,
            ))
        }
        [(first, one), (second, two)] if one == two && SEPARATORS.contains(one) => Some((
            [
                part.get(..*first)?,
                part.get(first + 1..*second)?,
                part.get(second + 1..)?,
            ],
            true,
        )),
        _ => None,
    }
}

fn class_of(c: char) -> u8 {
    if c.is_ascii_lowercase() {
        1
    } else if c.is_ascii_uppercase() {
        2
    } else if c.is_ascii_digit() {
        4
    } else if c.is_ascii() {
        8
    } else if c.is_alphabetic() {
        16
    } else {
        32
    }
}

/// Returns the number of characters in the selected classes. The classes are lowercase,
/// uppercase, digits, ASCII symbols, other letters and other characters.
fn cardinality(classes: u8) -> f64 {
    [(1, 26), (2, 26), (4, 10), (8, 33), (16, 66), (32, 100)]
        .iter()
        .filter(|(class, _)| classes & class != 0)
        .map(|(_, count)| f64::from(*count))
        .sum()
}

fn bruteforce(chars: &[char]) -> f64 {
    let classes = chars.iter().fold(0, |classes, c| classes | class_of(*c));
    cardinality(classes).powf(to_f64(chars.len()))
}

/// Adds a part for each range of characters. A range can have any character of its classes in each
/// place.
fn bruteforce_parts(chars: &[char], parts: &mut Vec<Part>) {
    for start in 0..chars.len() {
        let mut classes = 0;
        for (offset, c) in chars.iter().skip(start).enumerate() {
            classes |= class_of(*c);
            parts.push(Part {
                start,
                end: start + offset + 1,
                log10: to_f64(offset + 1) * cardinality(classes).log10(),
                kind: Kind::Bruteforce,
            });
        }
    }
}

/// The table of `cheapest`: one cell for each part count and each covered length.
struct Grid<T> {
    width: usize,
    cells: Vec<T>,
}

impl<T: Copy> Grid<T> {
    fn new(len: usize, value: T) -> Self {
        let width = len + 1;
        Self {
            width,
            cells: vec![value; width * width],
        }
    }

    fn get(&self, count: usize, end: usize) -> Option<T> {
        self.cells.get(count * self.width + end).copied()
    }

    fn set(&mut self, count: usize, end: usize, value: T) {
        if let Some(cell) = self.cells.get_mut(count * self.width + end) {
            *cell = value;
        }
    }
}

fn log10_factorial(count: usize) -> f64 {
    (2..=count).map(|step| to_f64(step).log10()).sum()
}

/// The decimal logarithm of `10^first + 10^second`.
fn log10_sum(first: f64, second: f64) -> f64 {
    let (high, low) = if first >= second {
        (first, second)
    } else {
        (second, first)
    };
    high + (1.0 + 10_f64.powf(low - high)).log10()
}

/// Finds the cheapest way to build the password from the parts. A way with `count` parts costs
/// `count!` times the product of their guesses, plus `10^(4 * (count - 1))`.
fn cheapest(parts: &[Part], len: usize) -> (f64, Vec<Part>) {
    let mut by_end: Vec<Vec<usize>> = vec![Vec::new(); len + 1];
    for (index, part) in parts.iter().enumerate() {
        if let Some(list) = by_end.get_mut(part.end) {
            list.push(index);
        }
    }
    let mut cost = Grid::new(len, f64::INFINITY);
    let mut back: Grid<Option<usize>> = Grid::new(len, None);
    cost.set(0, 0, 0.0);
    for (end, list) in by_end.iter().enumerate() {
        for &index in list {
            let Some(part) = parts.get(index) else {
                continue;
            };
            let whole = part.start == 0 && part.end == len;
            let floor = if whole {
                0.0
            } else if part.end - part.start == 1 {
                1.0
            } else {
                MIN_PART_LOG10
            };
            let price = part.log10.max(floor);
            for count in 1..=end {
                let before = cost.get(count - 1, part.start).unwrap_or(f64::INFINITY);
                let total = before + price;
                if total < cost.get(count, end).unwrap_or(f64::INFINITY) {
                    cost.set(count, end, total);
                    back.set(count, end, Some(index));
                }
            }
        }
    }
    let best = (1..=len)
        .filter_map(|count| {
            let sum = cost.get(count, len).filter(|sum| sum.is_finite())?;
            let total = log10_sum(
                log10_factorial(count) + sum,
                PART_STEP_LOG10 * to_f64(count - 1),
            );
            Some((total, count))
        })
        .min_by(|left, right| left.0.total_cmp(&right.0));
    let Some((total, count)) = best else {
        return (0.0, Vec::new());
    };
    let mut chosen = Vec::new();
    let (mut count, mut end) = (count, len);
    while count > 0 {
        let Some(part) = back
            .get(count, end)
            .flatten()
            .and_then(|index| parts.get(index))
        else {
            break;
        };
        chosen.push(*part);
        end = part.start;
        count -= 1;
    }
    (total, chosen)
}

fn weakness_of(chosen: &[Part], len: usize) -> Weakness {
    chosen
        .iter()
        .filter(|part| part.kind != Kind::Bruteforce)
        .max_by_key(|part| part.end - part.start)
        .map_or(Weakness::Short, |part| match part.kind {
            Kind::Common if part.start == 0 && part.end == len => Weakness::CommonPassword,
            Kind::Common => Weakness::CommonWord,
            Kind::Context => Weakness::ContextWord,
            Kind::Sequence => Weakness::Sequence,
            Kind::Repeat => Weakness::Repeat,
            Kind::Keyboard => Weakness::KeyboardRow,
            Kind::Date => Weakness::Date,
            Kind::Bruteforce => Weakness::Short,
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rate(password: &str) -> Estimate {
        estimate(password, &[])
    }

    #[test]
    fn a_common_password_is_weak_in_each_form() {
        for password in [
            "password", "Password", "PASSWORD", "p@ssw0rd", "drowssap", "dragon",
        ] {
            let estimate = rate(password);
            assert_eq!(estimate.level, Level::Weak, "{password}");
            assert_eq!(
                estimate.weakness,
                Some(Weakness::CommonPassword),
                "{password}"
            );
        }
    }

    #[test]
    fn a_word_with_a_year_is_weak() {
        let estimate = rate("Summer2024!");
        assert_eq!(estimate.level, Level::Weak);
        assert_eq!(estimate.weakness, Some(Weakness::CommonWord));
    }

    #[test]
    fn patterns_give_their_weakness() {
        let cases = [
            ("lmnopqrstu", Weakness::Sequence),
            ("97531", Weakness::Sequence),
            ("xkcdxkcdxkcd", Weakness::Repeat),
            ("zzzzzzzzzz", Weakness::Repeat),
            ("[poiuytrew", Weakness::KeyboardRow),
            ("3edc4rfv", Weakness::KeyboardRow),
            ("15.07.1990", Weakness::Date),
            ("19900715", Weakness::Date),
        ];
        for (password, weakness) in cases {
            let estimate = rate(password);
            assert_eq!(estimate.level, Level::Weak, "{password}");
            assert_eq!(estimate.weakness, Some(weakness), "{password}");
        }
    }

    #[test]
    fn a_context_word_is_easy_to_guess() {
        let estimate = estimate("Personal2026", &["Personal vault"]);
        assert_eq!(estimate.level, Level::Weak);
        assert_eq!(estimate.weakness, Some(Weakness::ContextWord));
        assert!(rate("Personal2026").guesses_log10 > estimate.guesses_log10);
    }

    #[test]
    fn random_characters_rise_with_the_length() {
        assert_eq!(rate("x7#Qm2$v").level, Level::Good);
        let long = rate("j[drn3&|6xQ=JkaB1CDJ");
        assert_eq!(long.level, Level::Strong);
        assert_eq!(long.weakness, None);
        assert_eq!(rate("x7#Qm2").weakness, Some(Weakness::Short));
    }

    #[test]
    fn each_level_starts_at_its_limit() {
        assert_eq!(level_of(11.99), Level::Weak);
        assert_eq!(level_of(FAIR_FROM), Level::Fair);
        assert_eq!(level_of(GOOD_FROM), Level::Good);
        assert_eq!(level_of(STRONG_FROM), Level::Strong);
    }

    #[test]
    fn random_characters_after_a_word_raise_the_estimate() {
        let steps = [
            "dragon",
            "dragon#Qv9",
            "dragon#Qv9xL!2",
            "dragon#Qv9xL!2kP7z",
        ];
        let levels: Vec<f64> = steps.iter().map(|text| rate(text).guesses_log10).collect();
        assert!(levels.is_sorted(), "{levels:?}");
        assert_eq!(rate("dragon").level, Level::Weak);
        assert_eq!(rate("dragon#Qv9xL!2kP7z").level, Level::Strong);
    }

    #[test]
    fn any_text_gives_an_estimate_quickly() {
        assert_eq!(rate("").weakness, Some(Weakness::Short));
        for password in [
            "пароль2024",
            "😀😀😀😀",
            "a\u{0}b",
            "1/1/1",
            "....----",
            "İstanbul",
        ] {
            let estimate = rate(password);
            assert!(estimate.guesses_log10.is_finite(), "{password}");
        }
        let long = "ab1!".repeat(500);
        let estimate = rate(&long);
        assert_eq!(estimate.level, Level::Strong);
        assert!(estimate.guesses_log10 > 400.0);
    }
}
