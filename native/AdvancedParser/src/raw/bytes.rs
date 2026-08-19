//! 저수준 바이트 유틸 — parser_ryu/raw_common.py 이식.
//! 경계검사 안전 읽기(u16/u32/u64), FILETIME 변환, USA fixup, byte 통계.

/// 경계 안전 little-endian 읽기. 범위 벗어나면 None.
#[inline]
pub fn u16le(buf: &[u8], off: usize) -> Option<u16> {
    buf.get(off..off + 2).map(|b| u16::from_le_bytes([b[0], b[1]]))
}

#[inline]
pub fn u32le(buf: &[u8], off: usize) -> Option<u32> {
    buf.get(off..off + 4)
        .map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]))
}

#[inline]
pub fn u64le(buf: &[u8], off: usize) -> Option<u64> {
    buf.get(off..off + 8).map(|b| {
        u64::from_le_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]])
    })
}

/// Windows FILETIME(1601-01-01 기준 100ns 틱) → Unix epoch 초(f64).
/// 0이면 None(미설정).
pub const FILETIME_UNIX_EPOCH_DIFF: i64 = 11_644_473_600; // 1601→1970 초
pub const TICKS_PER_SEC: i64 = 10_000_000;

pub fn filetime_to_unix_secs(ft: u64) -> Option<f64> {
    if ft == 0 {
        return None;
    }
    let secs = ft as i64 / TICKS_PER_SEC - FILETIME_UNIX_EPOCH_DIFF;
    let frac = (ft as i64 % TICKS_PER_SEC) as f64 / TICKS_PER_SEC as f64;
    Some(secs as f64 + frac)
}

/// 두 FILETIME 차이를 초(f64, 부호 유지)로. 한쪽이라도 0이면 None.
pub fn filetime_delta_secs(a: u64, b: u64) -> Option<f64> {
    if a == 0 || b == 0 {
        return None;
    }
    Some((a as i64 - b as i64) as f64 / TICKS_PER_SEC as f64)
}

/// NTFS Update Sequence Array fixup 적용.
/// FILE/RCRD 레코드의 섹터 말미 2바이트를 USA 원본으로 복원한다.
/// 반환: (복원된 바이트, fixup_valid). valid=false는 찢어짐/손상.
pub fn apply_usa_fixup(raw: &[u8], sector_size: usize) -> (Vec<u8>, bool) {
    if raw.len() < 8 {
        return (raw.to_vec(), false);
    }
    let usa_offset = match u16le(raw, 4) {
        Some(v) => v as usize,
        None => return (raw.to_vec(), false),
    };
    let usa_count = match u16le(raw, 6) {
        Some(v) => v as usize,
        None => return (raw.to_vec(), false),
    };
    if usa_count < 1 || usa_offset + usa_count * 2 > raw.len() {
        return (raw.to_vec(), false);
    }
    let mut fixed = raw.to_vec();
    let usn = &raw[usa_offset..usa_offset + 2];
    let mut valid = true;
    for i in 1..usa_count {
        let trailer = i * sector_size;
        if trailer < 2 || trailer > fixed.len() {
            valid = false;
            break;
        }
        let t = trailer - 2;
        if &raw[t..t + 2] != usn {
            valid = false;
        }
        let src = usa_offset + i * 2;
        if src + 2 > raw.len() {
            valid = false;
            break;
        }
        fixed[t] = raw[src];
        fixed[t + 1] = raw[src + 1];
    }
    (fixed, valid)
}

/// UTF-16LE 디코드, 말미 NUL 제거. 홀수 길이 꼬리 바이트는 무시,
/// 잘못된 서로게이트는 U+FFFD로 대체 (Python errors="replace" 동등).
pub fn decode_utf16le(data: &[u8]) -> String {
    let units: Vec<u16> = data
        .chunks_exact(2)
        .map(|c| u16::from_le_bytes([c[0], c[1]]))
        .collect();
    let s: String = char::decode_utf16(units)
        .map(|r| r.unwrap_or(char::REPLACEMENT_CHARACTER))
        .collect();
    s.trim_end_matches('\0').to_string()
}

/// FILETIME → 'YYYY-MM-DD HH:MM:SS.fffffff' (MFTECmd CSV 규약, 100ns 7자리).
/// raw_common.filetime_to_str 이식. 0 또는 범위 밖이면 빈 문자열.
pub fn filetime_to_str(ft: u64) -> String {
    if ft == 0 {
        return String::new();
    }
    let whole_seconds = ft / 10_000_000;
    let remainder_100ns = ft % 10_000_000;
    let days = (whole_seconds / 86_400) as i64;
    let secs = whole_seconds % 86_400;
    // 1601-01-01 = Unix 기준 -134,774일. civil_from_days(H. Hinnant) 사용.
    let z = days - 134_774 + 719_468;
    if z < 0 {
        return String::new();
    }
    let era = z / 146_097;
    let doe = z - era * 146_097; // [0, 146096]
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = if m <= 2 { y + 1 } else { y };
    if y > 9999 {
        return String::new(); // Python datetime OverflowError 동등
    }
    format!(
        "{:04}-{:02}-{:02} {:02}:{:02}:{:02}.{:07}",
        y,
        m,
        d,
        secs / 3600,
        (secs % 3600) / 60,
        secs % 60,
        remainder_100ns
    )
}

/// FILETIME 소수부가 전부 0이면 true (라운드 초 = 타임스톰핑 도구 흔적).
pub fn filetime_is_round_second(ft: u64) -> bool {
    ft != 0 && ft % 10_000_000 == 0
}

/// resident 데이터/슬랙 영역의 byte 통계.
/// raw_common.byte_statistics 이식 — pattern_score/min_period 포함.
#[derive(Debug, Clone, Default)]
pub struct ByteStats {
    pub len: usize,
    pub zero_ratio: f64,
    pub nonzero_ratio: f64,
    pub entropy: f64,             // Shannon bit/byte (= byte_entropy)
    pub dominant_byte_ratio: f64, // 최빈 byte 비율
    pub pattern_score: f64,       // 주기 1..=32 중 최대 반복 일치율
    pub min_period: usize,        // 일치율 ≥0.99인 최소 주기 (없으면 0)
}

pub const PATTERN_MAX_PERIOD: usize = 32;

pub fn byte_statistics(data: &[u8]) -> ByteStats {
    if data.is_empty() {
        return ByteStats::default();
    }
    let mut counts = [0u32; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let n = data.len() as f64;
    let zeros = counts[0] as f64;
    let mut entropy = 0.0f64;
    let mut dominant = 0u32;
    for &c in counts.iter() {
        if c > 0 {
            let p = c as f64 / n;
            entropy -= p * p.log2();
        }
        if c > dominant {
            dominant = c;
        }
    }
    let mut pattern_score = 0.0f64;
    let mut min_period = 0usize;
    let limit = PATTERN_MAX_PERIOD.min(data.len() / 2);
    for period in 1..=limit {
        let comparisons = data.len() - period;
        if comparisons == 0 {
            break;
        }
        let matches = (period..data.len())
            .filter(|&i| data[i] == data[i - period])
            .count();
        let score = matches as f64 / comparisons as f64;
        if score > pattern_score {
            pattern_score = score;
        }
        if min_period == 0 && score >= 0.99 {
            min_period = period;
        }
    }
    ByteStats {
        len: data.len(),
        zero_ratio: zeros / n,
        nonzero_ratio: (n - zeros) / n,
        entropy,
        dominant_byte_ratio: dominant as f64 / n,
        pattern_score,
        min_period,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn read_bounds() {
        let b = [0x01, 0x02, 0x03, 0x04];
        assert_eq!(u16le(&b, 0), Some(0x0201));
        assert_eq!(u32le(&b, 0), Some(0x04030201));
        assert_eq!(u16le(&b, 3), None); // 경계 초과
        assert_eq!(u64le(&b, 0), None);
    }

    #[test]
    fn filetime_roundtrip() {
        // 2024-01-17 21:20:00 UTC 근처 값 (spec 테스트에서 쓴 값)
        let ft: u64 = 133_500_000_000_000_000;
        let secs = filetime_to_unix_secs(ft).unwrap();
        assert!(secs > 1_700_000_000.0 && secs < 1_720_000_000.0);
        assert_eq!(filetime_to_unix_secs(0), None);
    }

    #[test]
    fn delta_sign_preserved() {
        let a = 20_000_000u64; // 2s
        let b = 10_000_000u64; // 1s
        assert_eq!(filetime_delta_secs(a, b), Some(1.0));
        assert_eq!(filetime_delta_secs(b, a), Some(-1.0));
        assert_eq!(filetime_delta_secs(a, 0), None);
    }

    #[test]
    fn stats_all_zero() {
        let s = byte_statistics(&[0u8; 100]);
        assert_eq!(s.zero_ratio, 1.0);
        assert_eq!(s.entropy, 0.0);
        assert_eq!(s.dominant_byte_ratio, 1.0);
    }

    #[test]
    fn stats_uniform_entropy() {
        // 0..=255 각 1개 → 엔트로피 8 bit/byte
        let data: Vec<u8> = (0..=255).collect();
        let s = byte_statistics(&data);
        assert!((s.entropy - 8.0).abs() < 1e-9);
    }

    #[test]
    fn stats_pattern_period() {
        // "ABAB..." → 주기 2에서 완전 일치
        let data: Vec<u8> = std::iter::repeat([0x41u8, 0x42u8])
            .take(50)
            .flatten()
            .collect();
        let s = byte_statistics(&data);
        assert!(s.pattern_score >= 0.99);
        assert_eq!(s.min_period, 2);
    }

    #[test]
    fn filetime_str_epoch() {
        // Unix epoch = FILETIME 116444736000000000
        assert_eq!(
            filetime_to_str(116_444_736_000_000_000),
            "1970-01-01 00:00:00.0000000"
        );
        assert_eq!(filetime_to_str(0), "");
        // 100ns 소수부 7자리 유지
        assert_eq!(
            filetime_to_str(116_444_736_000_000_001),
            "1970-01-01 00:00:00.0000001"
        );
        assert!(filetime_is_round_second(116_444_736_000_000_000));
        assert!(!filetime_is_round_second(116_444_736_000_000_001));
    }

    #[test]
    fn utf16_decode() {
        // "a.txt" + NUL 패딩
        let raw: Vec<u8> = "a.txt\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        assert_eq!(decode_utf16le(&raw), "a.txt");
    }

    #[test]
    fn usa_fixup_valid() {
        // 최소 RCRD 유사: usa_offset=8, usa_count=2, sector_size=512
        let mut raw = vec![0u8; 512];
        raw[0..4].copy_from_slice(b"RCRD");
        raw[4] = 8; // usa_offset
        raw[6] = 2; // usa_count
        let usn = [0xAA, 0xBB];
        raw[8] = usn[0];
        raw[9] = usn[1];
        // 원본 값 저장 위치(usa_offset+2)
        raw[10] = 0x11;
        raw[11] = 0x22;
        // 섹터1 말미(510..512)에 usn 스탬프
        raw[510] = usn[0];
        raw[511] = usn[1];
        let (fixed, valid) = apply_usa_fixup(&raw, 512);
        assert!(valid);
        assert_eq!(&fixed[510..512], &[0x11, 0x22]); // 복원됨
    }
}
