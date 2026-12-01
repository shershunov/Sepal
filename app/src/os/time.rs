use windows_sys::Win32::Foundation::{FILETIME, SYSTEMTIME};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};

/// The seconds from 1601-01-01 to 1970-01-01.
const EPOCH_DIFFERENCE: i64 = 11_644_473_600;
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// Returns the local date, for example `30 Nov 2026`.
pub(crate) fn local_date(unix_seconds: i64) -> Option<String> {
    let local = local_time(unix_seconds)?;
    let month = MONTHS.get(usize::from(local.wMonth).checked_sub(1)?)?;
    Some(format!("{} {month} {}", local.wDay, local.wYear))
}

/// Returns the local date and time, for example `30 Nov 2026 17:35`.
pub(crate) fn local_date_time(unix_seconds: i64) -> Option<String> {
    let local = local_time(unix_seconds)?;
    let month = MONTHS.get(usize::from(local.wMonth).checked_sub(1)?)?;
    Some(format!(
        "{} {month} {} {:02}:{:02}",
        local.wDay, local.wYear, local.wHour, local.wMinute
    ))
}

fn local_time(unix_seconds: i64) -> Option<SYSTEMTIME> {
    let ticks = u64::try_from(unix_seconds.checked_add(EPOCH_DIFFERENCE)?)
        .ok()?
        .checked_mul(10_000_000)?;
    let file_time = FILETIME {
        dwLowDateTime: u32::try_from(ticks & 0xffff_ffff).ok()?,
        dwHighDateTime: u32::try_from(ticks >> 32).ok()?,
    };
    let mut utc = SYSTEMTIME::default();
    let mut local = SYSTEMTIME::default();
    // SAFETY: the structures live during the calls. A null time zone is the current time zone.
    let ok = unsafe {
        FileTimeToSystemTime(&raw const file_time, &raw mut utc) != 0
            && SystemTimeToTzSpecificLocalTime(std::ptr::null(), &raw const utc, &raw mut local)
                != 0
    };
    ok.then_some(local)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn local_date_gives_a_day_month_and_year() {
        // Noon in UTC on day 15 of the month: each time zone has the same month.
        let date = local_date(1_763_208_000).unwrap();
        assert!(date.ends_with("Nov 2025"), "{date}");
    }
}
