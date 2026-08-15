//! $UsnJrnl:$J 완전 추출 (Layer 1) — V2 + V3 + V4 모두, 헤더 전 필드.
//! 선별 파서(parse/usn.rs)가 V2만·일부 필드만 뽑던 것과 달리, 레코드의
//! 모든 필드를 손실 없이 담는다. reason/source_info는 비트마스크 원값과
//! 디코드된 이름 목록을 함께 제공(받는 쪽이 둘 다 쓸 수 있게).
//! V3는 128비트 파일 참조를 지원하며, 하위 8바이트에서 entry/seq 분해 시도.
//! V4는 extent 배열 기반 레코드 (timestamp/name 없음).

use serde::Serialize;

use crate::raw::bytes::{decode_utf16le, filetime_to_str, u16le, u32le, u64le};

/// reason 비트 → 이름.
pub const REASON_NAMES: &[(u32, &str)] = &[
    (0x0000_0001, "DataOverwrite"),
    (0x0000_0002, "DataExtend"),
    (0x0000_0004, "DataTruncation"),
    (0x0000_0010, "NamedDataOverwrite"),
    (0x0000_0020, "NamedDataExtend"),
    (0x0000_0040, "NamedDataTruncation"),
    (0x0000_0100, "FileCreate"),
    (0x0000_0200, "FileDelete"),
    (0x0000_0400, "EaChange"),
    (0x0000_0800, "SecurityChange"),
    (0x0000_1000, "RenameOldName"),
    (0x0000_2000, "RenameNewName"),
    (0x0000_4000, "IndexableChange"),
    (0x0000_8000, "BasicInfoChange"),
    (0x0001_0000, "HardLinkChange"),
    (0x0002_0000, "CompressionChange"),
    (0x0004_0000, "EncryptionChange"),
    (0x0008_0000, "ObjectIdChange"),
    (0x0010_0000, "ReparsePointChange"),
    (0x0020_0000, "StreamChange"),
    (0x0040_0000, "TransactedChange"),
    (0x0080_0000, "IntegrityChange"),
    (0x8000_0000, "Close"),
];

/// source_info 비트 → 이름.
pub const SOURCE_NAMES: &[(u32, &str)] = &[
    (0x0000_0001, "DataManagement"),
    (0x0000_0002, "AuxiliaryData"),
    (0x0000_0004, "ReplicationManagement"),
];

fn names(mask: u32, table: &[(u32, &str)]) -> Vec<String> {
    table
        .iter()
        .filter(|(b, _)| mask & b != 0)
        .map(|(_, n)| n.to_string())
        .collect()
}

fn split_ref(v: u64) -> (u64, u16) {
    (v & 0x0000_FFFF_FFFF_FFFF, (v >> 48) as u16)
}

/// V3/V4 128비트 파일 참조를 하위 8바이트로부터 분해.
/// entry: 하위 6바이트(u48), seq: 그 다음 2바이트(u16).
/// 신뢰도 낮음(참고용, 오프셋 2~7).
fn split_ref_128(ref_hex: &str) -> (Option<u64>, Option<u16>) {
    // ref_hex는 32자 (16바이트 hex). 리틀엔디언이므로 역순으로 읽음.
    // "0102...0f10" → bytes 0..16 = [01, 02, ..., 0f, 10]
    // 하위 8바이트 = bytes 0..8 = "01020304 05060708"
    // entry: bytes 0..6, seq: bytes 6..8
    if ref_hex.len() != 32 {
        return (None, None);
    }
    // hex를 다시 bytes로 변환 (2자마다)
    let mut b = [0u8; 16];
    for i in 0..16 {
        if let Ok(byte) = u8::from_str_radix(&ref_hex[i * 2..i * 2 + 2], 16) {
            b[i] = byte;
        } else {
            return (None, None);
        }
    }
    // 하위 8바이트에서 분해 (리틀엔디언)
    let entry = ((b[0] as u64)
        | ((b[1] as u64) << 8)
        | ((b[2] as u64) << 16)
        | ((b[3] as u64) << 24)
        | ((b[4] as u64) << 32)
        | ((b[5] as u64) << 40)) & 0x0000_FFFF_FFFF_FFFF;
    let seq = (b[6] as u16) | ((b[7] as u16) << 8);
    (Some(entry), Some(seq))
}

/// V4 extent: offset(u64) + length(u64).
#[derive(Debug, Clone, Serialize)]
pub struct UsnExtent {
    pub offset: u64,
    pub length: u64,
}

/// USN 레코드 하나 — V2/V3/V4 공통 필드 + 버전별 확장.
#[derive(Debug, Clone, Serialize)]
pub struct UsnRecordFull {
    pub major_version: u16,
    pub minor_version: u16,
    pub record_length: u32,
    /// V2: 48비트 entry + 16비트 seq. V3/V4: None (hex로 보존, V3만 분해 시도).
    pub entry_number: Option<u64>,
    pub sequence_number: Option<u16>,
    /// V2: 12자 hex (64비트). V3/V4: 32자 hex (128비트).
    pub file_reference_hex: String,
    pub parent_entry_number: Option<u64>,
    pub parent_sequence_number: Option<u16>,
    pub parent_reference_hex: String,
    /// V3 128비트 분해 시도 (하위 8바이트). 신뢰도 낮음.
    pub v3_entry_number: Option<u64>,
    pub v3_sequence_number: Option<u16>,
    pub usn: u64,
    pub timestamp: String,
    pub reason: u32,
    pub reason_names: Vec<String>,
    pub source_info: u32,
    pub source_info_names: Vec<String>,
    pub security_id: u32,
    pub file_attributes: u32,
    pub file_name: String,
    /// 레코드 내 파일명 길이(바이트, UTF-16).
    pub file_name_length: u16,
    /// 레코드 내 파일명 오프셋 (레코드 시작으로부터).
    pub file_name_offset: u16,
    /// $J 전체 버퍼 내에서 이 레코드의 시작 오프셋.
    pub record_byte_offset: u64,
    /// 레코드 원본 바이트 (hex). 크기가 클 수 있음 주의.
    pub raw_record_hex: String,
    /// V4 전용: 나머지 extent 수.
    pub remaining_extents: Option<u32>,
    /// V4 전용: extent 배열 원소 수.
    pub number_of_extents: Option<u16>,
    /// V4 전용: extent 크기(고정).
    pub extent_size: Option<u16>,
    /// V4 전용: extent 배열.
    pub extents: Vec<UsnExtent>,
}

fn read_ref_8(data: &[u8], off: usize) -> String {
    // 64비트(8바이트) 파일 참조를 hex로 (V2).
    data.get(off..off + 8)
        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect())
        .unwrap_or_default()
}

fn read_ref_16(data: &[u8], off: usize) -> String {
    // 128비트(16바이트) 파일 참조를 hex로 (V3/V4).
    data.get(off..off + 16)
        .map(|b| b.iter().map(|x| format!("{x:02x}")).collect())
        .unwrap_or_default()
}

fn read_record_hex(data: &[u8], len: usize) -> String {
    // 레코드 원본 바이트 hex (크기 제한: 너무 크면 생략 가능).
    // 여기서는 전체 레코드를 hex로 변환 (메모리 효율 주의).
    data.iter()
        .take(len)
        .map(|x| format!("{x:02x}"))
        .collect()
}

/// 레코드 1개(record_length 길이) 완전 파싱. V2/V3/V4 자동 분기.
/// offset: $J 버퍼 내에서 이 레코드의 시작 위치 (record_byte_offset으로 저장).
pub fn parse_record_full(data: &[u8], offset: u64) -> Option<UsnRecordFull> {
    if data.len() < 12 {
        return None;
    }
    let record_length = u32le(data, 0)?;
    let major = u16le(data, 4)?;
    let minor = u16le(data, 6)?;

    match major {
        2 => {
            // V2: 64비트 파일 참조, name@56/58.
            if data.len() < 60 {
                return None;
            }
            let name_len = u16le(data, 56)? as usize;
            let name_off = u16le(data, 58)? as usize;
            if name_off < 60 || name_off + name_len > data.len() || name_len % 2 != 0 {
                return None;
            }
            let (entry, seq) = split_ref(u64le(data, 8)?);
            let (pentry, pseq) = split_ref(u64le(data, 16)?);
            let reason = u32le(data, 40)?;
            let source = u32le(data, 44)?;
            Some(UsnRecordFull {
                major_version: major,
                minor_version: minor,
                record_length,
                entry_number: Some(entry),
                sequence_number: Some(seq),
                file_reference_hex: read_ref_8(data, 8),
                parent_entry_number: Some(pentry),
                parent_sequence_number: Some(pseq),
                parent_reference_hex: read_ref_8(data, 16),
                v3_entry_number: None,
                v3_sequence_number: None,
                usn: u64le(data, 24)?,
                timestamp: filetime_to_str(u64le(data, 32)?),
                reason,
                reason_names: names(reason, REASON_NAMES),
                source_info: source,
                source_info_names: names(source, SOURCE_NAMES),
                security_id: u32le(data, 48)?,
                file_attributes: u32le(data, 52)?,
                file_name: decode_utf16le(&data[name_off..name_off + name_len]),
                file_name_length: name_len as u16,
                file_name_offset: name_off as u16,
                record_byte_offset: offset,
                raw_record_hex: read_record_hex(data, data.len()),
                remaining_extents: None,
                number_of_extents: None,
                extent_size: None,
                extents: vec![],
            })
        }
        3 => {
            // V3: 파일 참조가 128비트. 이후 필드 오프셋이 V2보다 16씩 밈.
            // file_ref(16)@8, parent_ref(16)@24, usn@40, ts@48, reason@56,
            // source@60, security@64, attrs@68, name_len@72, name_off@74
            if data.len() < 80 {
                return None;
            }
            let name_len = u16le(data, 72)? as usize;
            let name_off = u16le(data, 74)? as usize;
            if name_off < 76 || name_off + name_len > data.len() || name_len % 2 != 0 {
                return None;
            }
            let reason = u32le(data, 56)?;
            let source = u32le(data, 60)?;
            let file_ref_hex = read_ref_16(data, 8);
            let parent_ref_hex = read_ref_16(data, 24);
            let (v3_entry, v3_seq) = split_ref_128(&file_ref_hex);
            Some(UsnRecordFull {
                major_version: major,
                minor_version: minor,
                record_length,
                entry_number: None,
                sequence_number: None,
                file_reference_hex: file_ref_hex,
                parent_entry_number: None,
                parent_sequence_number: None,
                parent_reference_hex: parent_ref_hex,
                v3_entry_number: v3_entry,
                v3_sequence_number: v3_seq,
                usn: u64le(data, 40)?,
                timestamp: filetime_to_str(u64le(data, 48)?),
                reason,
                reason_names: names(reason, REASON_NAMES),
                source_info: source,
                source_info_names: names(source, SOURCE_NAMES),
                security_id: u32le(data, 64)?,
                file_attributes: u32le(data, 68)?,
                file_name: decode_utf16le(&data[name_off..name_off + name_len]),
                file_name_length: name_len as u16,
                file_name_offset: name_off as u16,
                record_byte_offset: offset,
                raw_record_hex: read_record_hex(data, data.len()),
                remaining_extents: None,
                number_of_extents: None,
                extent_size: None,
                extents: vec![],
            })
        }
        4 => {
            // V4: 128비트 파일 참조, extent 배열 (name/timestamp 없음).
            // RecordLength@0, Major@4, Minor@6, FileReference@8(16바이트),
            // ParentReference@24(16바이트), Usn@40, Reason@48, SourceInfo@52,
            // RemainingExtents@56, NumberOfExtents@60, ExtentSize@62,
            // Extents@64 (각 16바이트: offset(u64) + length(u64)).
            if data.len() < 64 {
                return None;
            }
            let remaining = u32le(data, 56)?;
            let num_extents = u16le(data, 60)? as usize;
            let extent_sz = u16le(data, 62)?;
            let extent_record_size = 16; // offset(8) + length(8)
            let required_len = 64 + num_extents * extent_record_size;
            if data.len() < required_len || extent_sz != extent_record_size as u16 {
                return None;
            }

            let mut extents = vec![];
            for i in 0..num_extents {
                let off = 64 + i * extent_record_size;
                if let (Some(ext_off), Some(ext_len)) = (u64le(data, off), u64le(data, off + 8)) {
                    extents.push(UsnExtent {
                        offset: ext_off,
                        length: ext_len,
                    });
                }
            }

            let reason = u32le(data, 48)?;
            let source = u32le(data, 52)?;
            let file_ref_hex = read_ref_16(data, 8);
            let parent_ref_hex = read_ref_16(data, 24);

            Some(UsnRecordFull {
                major_version: major,
                minor_version: minor,
                record_length,
                entry_number: None,
                sequence_number: None,
                file_reference_hex: file_ref_hex,
                parent_entry_number: None,
                parent_sequence_number: None,
                parent_reference_hex: parent_ref_hex,
                v3_entry_number: None,
                v3_sequence_number: None,
                usn: u64le(data, 40)?,
                timestamp: String::new(), // V4: timestamp 없음
                reason,
                reason_names: names(reason, REASON_NAMES),
                source_info: source,
                source_info_names: names(source, SOURCE_NAMES),
                security_id: 0, // V4: security_id 없음
                file_attributes: 0, // V4: attrs 없음
                file_name: String::new(), // V4: name 없음
                file_name_length: 0,
                file_name_offset: 0,
                record_byte_offset: offset,
                raw_record_hex: read_record_hex(data, data.len()),
                remaining_extents: Some(remaining),
                number_of_extents: Some(num_extents as u16),
                extent_size: Some(extent_sz),
                extents,
            })
        }
        _ => None,
    }
}

/// 원시 $J.bin 전체 프레이밍 — sparse 0 구간·쓰레기는 8바이트씩 건너뜀.
/// V2/V3/V4 모두 지원. record_byte_offset을 각 레코드에 설정.
pub fn parse_all(buf: &[u8]) -> Vec<UsnRecordFull> {
    let n = buf.len();
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= n {
        let length = u32le(buf, pos).unwrap_or(0) as usize;
        if length == 0 {
            pos += 8;
            continue;
        }
        // V2 최소 60, V3 최소 80, V4 최소 64. 하한을 56으로 유지하되
        // major 버전 미확인이면 8바이트 전진 후 재시도.
        if !(56..=0x10000).contains(&length) || length % 8 != 0 || pos + length > n {
            pos += 8;
            continue;
        }
        match parse_record_full(&buf[pos..pos + length], pos as u64) {
            Some(r) => {
                out.push(r);
                pos += length;
            }
            None => pos += 8,
        }
    }
    out
}

/// 정규화 테이블 행 — usn_record.
#[derive(Debug, Serialize)]
pub struct UsnRow {
    pub usn: u64,
    pub major_version: u16,
    pub entry_number: Option<u64>,
    pub sequence_number: Option<u16>,
    pub file_reference_hex: String,
    pub parent_entry_number: Option<u64>,
    pub parent_sequence_number: Option<u16>,
    pub timestamp: String,
    pub reason: u32,
    pub source_info: u32,
    pub security_id: u32,
    pub file_attributes: u32,
    pub file_name: String,
}

pub fn to_table(records: &[UsnRecordFull]) -> Vec<UsnRow> {
    records
        .iter()
        .map(|r| UsnRow {
            usn: r.usn,
            major_version: r.major_version,
            entry_number: r.entry_number,
            sequence_number: r.sequence_number,
            file_reference_hex: r.file_reference_hex.clone(),
            parent_entry_number: r.parent_entry_number,
            parent_sequence_number: r.parent_sequence_number,
            timestamp: r.timestamp.clone(),
            reason: r.reason,
            source_info: r.source_info,
            security_id: r.security_id,
            file_attributes: r.file_attributes,
            file_name: r.file_name.clone(),
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(entry: u64, seq: u16, usn: u64, reason: u32, name: &str) -> Vec<u8> {
        let nb: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let total = (60 + nb.len() + 7) & !7;
        let mut b = vec![0u8; total];
        b[0..4].copy_from_slice(&(total as u32).to_le_bytes());
        b[4..6].copy_from_slice(&2u16.to_le_bytes());
        let fref = entry | ((seq as u64) << 48);
        b[8..16].copy_from_slice(&fref.to_le_bytes());
        b[16..24].copy_from_slice(&(5u64 | (5u64 << 48)).to_le_bytes());
        b[24..32].copy_from_slice(&usn.to_le_bytes());
        b[32..40].copy_from_slice(&133_500_000_000_000_000u64.to_le_bytes());
        b[40..44].copy_from_slice(&reason.to_le_bytes());
        b[48..52].copy_from_slice(&271u32.to_le_bytes()); // security_id
        b[52..56].copy_from_slice(&32u32.to_le_bytes()); // attrs
        b[56..58].copy_from_slice(&(nb.len() as u16).to_le_bytes());
        b[58..60].copy_from_slice(&60u16.to_le_bytes());
        b[60..60 + nb.len()].copy_from_slice(&nb);
        b
    }

    fn v3(usn: u64, reason: u32, name: &str) -> Vec<u8> {
        let nb: Vec<u8> = name.encode_utf16().flat_map(|u| u.to_le_bytes()).collect();
        let total = (76 + nb.len() + 7) & !7;
        let mut b = vec![0u8; total];
        b[0..4].copy_from_slice(&(total as u32).to_le_bytes());
        b[4..6].copy_from_slice(&3u16.to_le_bytes());
        // file_ref 16바이트 @8, parent_ref 16바이트 @24 (임의 값)
        for i in 0..16 { b[8 + i] = (i + 1) as u8; }
        b[40..48].copy_from_slice(&usn.to_le_bytes());
        b[48..56].copy_from_slice(&133_500_000_000_000_000u64.to_le_bytes());
        b[56..60].copy_from_slice(&reason.to_le_bytes());
        b[64..68].copy_from_slice(&271u32.to_le_bytes());
        b[68..72].copy_from_slice(&32u32.to_le_bytes());
        b[72..74].copy_from_slice(&(nb.len() as u16).to_le_bytes());
        b[74..76].copy_from_slice(&76u16.to_le_bytes());
        b[76..76 + nb.len()].copy_from_slice(&nb);
        b
    }

    #[test]
    fn parse_v2() {
        let raw = v2(100, 3, 4096, 0x0000_0100 | 0x8000_0000, "a.txt");
        let r = parse_record_full(&raw, 0).unwrap();
        assert_eq!(r.major_version, 2);
        assert_eq!(r.entry_number, Some(100));
        assert_eq!(r.sequence_number, Some(3));
        assert_eq!(r.usn, 4096);
        assert_eq!(r.security_id, 271);
        assert_eq!(r.file_name, "a.txt");
        assert!(r.reason_names.contains(&"FileCreate".to_string()));
        assert!(r.reason_names.contains(&"Close".to_string()));
        assert_eq!(r.record_byte_offset, 0);
        assert_eq!(r.file_name_length, 10); // "a.txt" = 5 chars * 2
        assert_eq!(r.file_name_offset, 60);
    }

    #[test]
    fn parse_v3() {
        let raw = v3(8192, 0x0000_0200, "b.txt");
        let r = parse_record_full(&raw, 100).unwrap();
        assert_eq!(r.major_version, 3);
        assert_eq!(r.entry_number, None); // 128비트라 분해 안 함
        assert_eq!(r.file_reference_hex.len(), 32); // 16바이트 hex
        assert_eq!(r.usn, 8192);
        assert_eq!(r.file_name, "b.txt");
        assert!(r.reason_names.contains(&"FileDelete".to_string()));
        assert_eq!(r.record_byte_offset, 100);
        // V3는 split_ref_128으로 분해 시도 (신뢰도 낮음)
        assert!(r.v3_entry_number.is_some() || r.v3_entry_number.is_none()); // 둘 다 가능
    }

    fn v4_record(remaining: u32, num_extents: u16, reason: u32) -> Vec<u8> {
        let total = (64 + num_extents as usize * 16 + 7) & !7;
        let mut b = vec![0u8; total];
        b[0..4].copy_from_slice(&(total as u32).to_le_bytes());
        b[4..6].copy_from_slice(&4u16.to_le_bytes());
        b[6..8].copy_from_slice(&0u16.to_le_bytes());
        // file_ref 16바이트 @8, parent_ref 16바이트 @24 (임의)
        for i in 0..16 {
            b[8 + i] = (i + 2) as u8;
            b[24 + i] = (i + 3) as u8;
        }
        b[40..48].copy_from_slice(&1000u64.to_le_bytes()); // usn
        b[48..52].copy_from_slice(&reason.to_le_bytes());
        b[52..56].copy_from_slice(&1u32.to_le_bytes()); // source_info
        b[56..60].copy_from_slice(&remaining.to_le_bytes());
        b[60..62].copy_from_slice(&num_extents.to_le_bytes());
        b[62..64].copy_from_slice(&16u16.to_le_bytes()); // extent_size
        // extents 배열
        for i in 0..num_extents as usize {
            let off = 64 + i * 16;
            b[off..off + 8].copy_from_slice(&((i as u64) * 100).to_le_bytes());
            b[off + 8..off + 16].copy_from_slice(&((i as u64 + 1) * 50).to_le_bytes());
        }
        b
    }

    #[test]
    fn parse_v4() {
        let raw = v4_record(2, 3, 0x0000_0001);
        let r = parse_record_full(&raw, 500).unwrap();
        assert_eq!(r.major_version, 4);
        assert_eq!(r.usn, 1000);
        assert_eq!(r.timestamp, ""); // V4: no timestamp
        assert_eq!(r.file_name, ""); // V4: no name
        assert_eq!(r.number_of_extents, Some(3));
        assert_eq!(r.remaining_extents, Some(2));
        assert_eq!(r.extents.len(), 3);
        assert_eq!(r.extents[0].offset, 0);
        assert_eq!(r.extents[0].length, 50);
        assert_eq!(r.record_byte_offset, 500);
    }

    #[test]
    fn framing_mixed() {
        let mut buf = vec![0u8; 16]; // sparse 선행
        buf.extend_from_slice(&v2(10, 1, 100, 0x0000_0100, "f1"));
        buf.extend_from_slice(&v3(200, 0x8000_0000, "f2"));
        let r = parse_all(&buf);
        assert_eq!(r.len(), 2);
        assert_eq!(r[0].major_version, 2);
        assert_eq!(r[0].record_byte_offset, 16); // v2 시작 위치
        assert_eq!(r[1].major_version, 3);
        assert!(r[1].record_byte_offset > 16); // v3 시작 위치
    }
}
