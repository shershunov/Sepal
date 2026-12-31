use chrono::{Datelike as _, NaiveDate};
use sepal_core::ApiKey;

use crate::{ApiExpiry, Draft};

fn parse_date(text: &str) -> Option<NaiveDate> {
    if text.len() != 10 {
        return None;
    }
    let date = text.parse::<NaiveDate>().ok()?;
    ((1..=9999).contains(&date.year()) && text == date.to_string()).then_some(date)
}

pub(crate) fn from_draft(draft: &Draft) -> Result<ApiKey, (&'static str, &'static str)> {
    let service = draft.api_service.trim();
    if service.is_empty() {
        return Err(("api-service", "Enter the service name."));
    }
    if draft.api_value.trim().is_empty() {
        return Err(("api-value", "Enter the API key."));
    }
    let expiry = draft.api_expiry.trim();
    if !expiry.is_empty() && parse_date(expiry).is_none() {
        return Err((
            "api-expiry",
            "Enter a valid date as YYYY-MM-DD or leave the field empty.",
        ));
    }
    Ok(ApiKey {
        service: service.to_owned(),
        value: draft.api_value.to_string(),
        expiry: expiry.to_owned(),
    })
}

pub(crate) fn expiry(text: &str, today: NaiveDate) -> ApiExpiry {
    let Some(date) = parse_date(text) else {
        return ApiExpiry {
            date: if text.is_empty() {
                "Not set"
            } else {
                "Invalid date"
            }
            .into(),
            ..ApiExpiry::default()
        };
    };
    let days = (date - today).num_days();
    let status = match days {
        ..0 => "Expired".to_owned(),
        0 => "Expires today".to_owned(),
        1 => "1 day left".to_owned(),
        _ => format!("{days} days left"),
    };
    ApiExpiry {
        date: date.format("%-d %b %Y").to_string().into(),
        status: status.into(),
        expired: days < 0,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn api_key_requires_service_and_value_and_preserves_every_byte() {
        let mut draft = Draft::default();
        assert_eq!(from_draft(&draft).err().unwrap().0, "api-service");
        draft.api_service = " GitHub ".into();
        draft.api_value = "   ".into();
        assert_eq!(from_draft(&draft).err().unwrap().0, "api-value");
        draft.api_value = " 00_a+/= ".into();
        let key = from_draft(&draft).unwrap();
        assert_eq!(key.service, "GitHub");
        assert!(key.value == " 00_a+/= ");
        assert!(key.expiry.is_empty());
        for date in [
            "2027-02-29",
            "1900-02-29",
            "2026-04-31",
            "2026-1-2",
            "0000-01-01",
        ] {
            draft.api_expiry = date.into();
            assert_eq!(from_draft(&draft).err().unwrap().0, "api-expiry");
        }
        draft.api_expiry = "2028-02-29".into();
        assert_eq!(from_draft(&draft).unwrap().expiry, "2028-02-29");
    }

    #[test]
    fn api_key_expires_after_the_last_local_day() {
        let today = NaiveDate::from_ymd_opt(2028, 2, 29).unwrap();
        let past = expiry("2028-02-28", today);
        assert!(past.expired);
        assert_eq!(past.date, "28 Feb 2028");
        assert_eq!(past.status, "Expired");
        let last = expiry("2028-02-29", today);
        assert!(!last.expired);
        assert_eq!(last.status, "Expires today");
        assert_eq!(expiry("2028-03-01", today).status, "1 day left");
        assert_eq!(expiry("2028-03-02", today).status, "2 days left");
        assert!(!expiry("", today).expired);
        assert_eq!(expiry("", today).date, "Not set");
    }
}
