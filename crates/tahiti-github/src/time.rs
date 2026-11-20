/// Parses an RFC 3339 UTC timestamp, `YYYY-MM-DDTHH:MM:SS[.fraction]Z`, into
/// Unix milliseconds. Offsets other than `Z` are refused rather than guessed.
pub(crate) fn parse_rfc3339_utc(value: &str) -> Option<u64> {
    let bytes = value.as_bytes();
    if bytes.len() < 20 || bytes.len() > 40 || bytes[bytes.len() - 1] != b'Z' {
        return None;
    }
    let field = |range: std::ops::Range<usize>| -> Option<u64> {
        let text = value.get(range)?;
        text.bytes()
            .all(|byte| byte.is_ascii_digit())
            .then(|| text.parse().ok())?
    };
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || bytes[10] != b'T'
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let (year, month, day) = (field(0..4)?, field(5..7)?, field(8..10)?);
    let (hour, minute, second) = (field(11..13)?, field(14..16)?, field(17..19)?);
    let rest = &value[19..value.len() - 1];
    let millis = match rest.strip_prefix('.') {
        None if rest.is_empty() => 0,
        Some(fraction)
            if !fraction.is_empty() && fraction.bytes().all(|byte| byte.is_ascii_digit()) =>
        {
            let padded = format!("{:0<3}", &fraction[..fraction.len().min(3)]);
            padded.parse().ok()?
        }
        _ => return None,
    };
    if !(1970..=9999).contains(&year)
        || !(1..=12).contains(&month)
        || day == 0
        || day > days_in_month(year, month)
        || hour > 23
        || minute > 59
        || second > 59
    {
        return None;
    }
    let days = days_from_civil(year, month, day);
    Some(((days * 24 + hour) * 60 + minute) * 60_000 + second * 1_000 + millis)
}

const fn leap(year: u64) -> bool {
    (year.is_multiple_of(4) && !year.is_multiple_of(100)) || year.is_multiple_of(400)
}

const fn days_in_month(year: u64, month: u64) -> u64 {
    match month {
        2 if leap(year) => 29,
        2 => 28,
        4 | 6 | 9 | 11 => 30,
        _ => 31,
    }
}

/// Days from 1970-01-01 to the given date.
fn days_from_civil(year: u64, month: u64, day: u64) -> u64 {
    let mut days = 0;
    for past in 1970..year {
        days += if leap(past) { 366 } else { 365 };
    }
    for past in 1..month {
        days += days_in_month(year, past);
    }
    days + day - 1
}

#[cfg(test)]
mod tests {
    use super::parse_rfc3339_utc;

    #[test]
    fn rfc3339_utc_timestamps_parse_exactly_and_refuse_everything_else() {
        assert_eq!(parse_rfc3339_utc("1970-01-01T00:00:00Z"), Some(0));
        assert_eq!(
            parse_rfc3339_utc("2026-11-19T00:00:00Z"),
            Some(1_795_046_400_000)
        );
        assert_eq!(
            parse_rfc3339_utc("2026-11-18T12:00:00.25Z"),
            Some(1_795_003_200_250)
        );
        assert_eq!(
            parse_rfc3339_utc("2024-02-29T23:59:59Z"),
            Some(1_709_251_199_000)
        );
        for invalid in [
            "",
            "2026-11-19",
            "2026-11-19T00:00:00",
            "2026-11-19T00:00:00+01:00",
            "2023-02-29T00:00:00Z",
            "2026-13-01T00:00:00Z",
            "2026-11-19T24:00:00Z",
            "2026-11-19T00:00:00.Z",
            "+026-11-19T00:00:00Z",
            "yesterday",
        ] {
            assert_eq!(parse_rfc3339_utc(invalid), None, "{invalid}");
        }
    }
}
