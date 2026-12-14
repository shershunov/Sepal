use sepal_core::BankCard;

use crate::Draft;

fn digits(value: &str) -> bool {
    value.bytes().all(|byte| byte.is_ascii_digit())
}

fn number_digits(text: &str) -> String {
    text.chars()
        .filter(|&ch| !matches!(ch, ' ' | '-'))
        .collect()
}

fn expiry_date(text: &str) -> Option<String> {
    let (month, year) = text.trim().split_at_checked(2)?;
    let year = year.strip_prefix('/').unwrap_or(year);
    if !digits(month) || !digits(year) || year.len() != 2 || !("01"..="12").contains(&month) {
        return None;
    }
    Some(format!("{month}/{year}"))
}

pub(crate) fn from_draft(draft: &Draft) -> Result<BankCard, (&'static str, &'static str)> {
    let number = number_digits(&draft.card_number);
    if !(12..=19).contains(&number.len()) || !digits(&number) {
        return Err(("card-number", "Enter a card number with 12 to 19 digits."));
    }
    let holder = draft.card_holder.trim();
    if holder.is_empty() {
        return Err(("card-holder", "Enter the name on the card."));
    }
    let expiry = expiry_date(&draft.card_expiry)
        .ok_or(("card-expiry", "Enter the expiry date as MM/YY."))?;
    let cvv = draft.card_cvv.trim();
    if !cvv.is_empty() && (!(3..=4).contains(&cvv.len()) || !digits(cvv)) {
        return Err(("card-cvv", "Enter 3 or 4 digits or leave the field empty."));
    }
    Ok(BankCard {
        number,
        holder: holder.to_owned(),
        expiry,
        cvv: cvv.to_owned(),
    })
}

pub(crate) fn suffix(number: &str) -> &str {
    if number.len() > 4 && digits(number) {
        number.get(number.len() - 4..).unwrap_or_default()
    } else {
        ""
    }
}

pub(crate) fn masked(text: &str) -> String {
    let number = number_digits(text);
    let last = suffix(&number);
    if last.is_empty() {
        return "••••".into();
    }
    format!("•••• •••• •••• {last}")
}

pub(crate) fn grouped(number: &str) -> String {
    let mut result = String::with_capacity(number.len() + number.len() / 4);
    for (index, ch) in number.chars().enumerate() {
        if index != 0 && index % 4 == 0 {
            result.push(' ');
        }
        result.push(ch);
    }
    result
}

#[cfg(any(test, feature = "demo"))]
pub(crate) fn sample() -> sepal_core::Item {
    let mut item = sepal_core::Item::default();
    item.kind = sepal_core::ItemKind::BankCard;
    item.title = "Everyday".into();
    item.tags = vec!["finance".into()];
    item.card.number = "4242424242421234".into();
    item.card.holder = "Anna Lake".into();
    item.card.expiry = "09/29".into();
    item.card.cvv = "007".into();
    item
}

#[cfg(test)]
mod tests {
    use super::*;

    fn draft() -> Draft {
        Draft {
            card_number: "0012 3456-7890 1234".into(),
            card_holder: " Anna Lake ".into(),
            card_expiry: "0929".into(),
            ..Draft::default()
        }
    }

    #[test]
    fn digits_keep_leading_zeros_and_the_code_is_optional() {
        let mut input = draft();
        for code in ["", "001", "0012"] {
            input.card_cvv = code.into();
            let card = from_draft(&input).unwrap();
            assert!(card.number == "0012345678901234");
            assert!(card.cvv == code);
            assert_eq!(card.expiry, "09/29");
            assert_eq!(card.holder, "Anna Lake");
            assert_eq!(masked(&input.card_number), "•••• •••• •••• 1234");
        }
    }

    #[test]
    fn card_numbers_round_trip_at_both_length_limits() {
        let mut input = draft();
        for number in ["001234567890", "0012345678901234567"] {
            input.card_number = grouped(number).into();
            let card = from_draft(&input).unwrap();
            assert!(card.number == number);
            assert_eq!(
                masked(&input.card_number),
                format!("•••• •••• •••• {}", suffix(number))
            );
        }
        for partial in ["", "123", "1234", "1234€"] {
            assert_eq!(masked(partial), "••••");
        }
    }

    #[test]
    fn invalid_fields_report_the_field_name() {
        let mut input = draft();
        for value in [
            "1234",
            "12345678901",
            "12345678901234567890",
            "001234567890a234",
        ] {
            input.card_number = value.into();
            assert_eq!(from_draft(&input).err().unwrap().0, "card-number");
        }
        let mut input = draft();
        for value in ["00/29", "13/29", "1/29", "02/2", "02//29", "01/xx", "€"] {
            input.card_expiry = value.into();
            assert_eq!(from_draft(&input).err().unwrap().0, "card-expiry");
        }
        let mut input = draft();
        for value in ["12", "00000", "+12", "12a"] {
            input.card_cvv = value.into();
            assert_eq!(from_draft(&input).err().unwrap().0, "card-cvv");
        }
        input.card_holder = " ".into();
        assert_eq!(from_draft(&input).err().unwrap().0, "card-holder");
    }
}
