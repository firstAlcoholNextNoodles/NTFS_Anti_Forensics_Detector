//! $MFT 완전 추출 (Layer 1) — 손실 없이 모든 필드를 뽑는다.
//! 선별 파서(parse/mft.rs)와 달리 판정/탐지를 하지 않고, 레코드의 모든 속성·
//! data run·플래그를 그대로 담는다. 받는 쪽(DuckDB)이 스키마를 자유롭게
//! 설계할 수 있도록 원본에 있는 정보를 버리지 않는다.
//!
//! 출력은 serde Serialize 구조체 → 완전덤프 JSONL(레코드=1줄) 또는
//! 정규화 테이블(extract/normalize.rs)로 분해.

use serde::Serialize;

use crate::raw::bytes::{
    apply_usa_fixup, decode_utf16le, filetime_to_str, u16le, u32le, u64le,
};

pub const DEFAULT_RECORD_SIZE: usize = 1024;
pub const SECTOR_SIZE: usize = 512;
const ATTR_END: u32 = 0xFFFF_FFFF;

/// 속성 타입 코드 → 이름 (전 타입).
pub fn attr_type_name(code: u32) -> &'static str {
    match code {
        0x10 => "$STANDARD_INFORMATION",
        0x20 => "$ATTRIBUTE_LIST",
        0x30 => "$FILE_NAME",
        0x40 => "$OBJECT_ID",
        0x50 => "$SECURITY_DESCRIPTOR",
        0x60 => "$VOLUME_NAME",
        0x70 => "$VOLUME_INFORMATION",
        0x80 => "$DATA",
        0x90 => "$INDEX_ROOT",
        0xA0 => "$INDEX_ALLOCATION",
        0xB0 => "$BITMAP",
        0xC0 => "$REPARSE_POINT",
        0xD0 => "$EA_INFORMATION",
        0xE0 => "$EA",
        0xF0 => "$PROPERTY_SET",
        0x100 => "$LOGGED_UTILITY_STREAM",
        _ => "$UNKNOWN",
    }
}

const NS_NAMES: [&str; 4] = ["POSIX", "WIN32", "DOS", "WIN32_AND_DOS"];

/// data run 하나 — non-resident 속성의 클러스터 실행.
#[derive(Debug, Clone, Serialize)]
pub struct DataRun {
    pub vcn_start: u64,
    /// 희소(sparse) 구간이면 None (LCN 없음).
    pub lcn_start: Option<i64>,
    pub cluster_count: u64,
}

/// $STANDARD_INFORMATION 파싱 결과.
#[derive(Debug, Clone, Serialize)]
pub struct StandardInfo {
    pub created: String,
    pub modified: String,
    pub mft_modified: String,
    pub accessed: String,
    pub file_attributes: u32,
    pub max_versions: Option<u32>,
    pub version: Option<u32>,
    pub class_id: Option<u32>,
    pub owner_id: Option<u32>,
    pub security_id: Option<u32>,
    pub quota_charged: Option<u64>,
    pub usn: Option<u64>,
}

/// $FILE_NAME 파싱 결과.
#[derive(Debug, Clone, Serialize)]
pub struct FileName {
    pub parent_entry: u64,
    pub parent_sequence: u16,
    pub created: String,
    pub modified: String,
    pub mft_modified: String,
    pub accessed: String,
    pub alloc_size: u64,
    pub real_size: u64,
    pub flags: u32,
    pub namespace: String,
    pub name: String,
}

/// $OBJECT_ID 파싱 결과.
#[derive(Debug, Clone, Serialize)]
pub struct ObjectIdData {
    pub object_id: String,       // 16바이트 hex @ offset 0
    pub birth_volume_id: String, // 16바이트 hex @ offset 16
    pub birth_object_id: String, // 16바이트 hex @ offset 32
    pub domain_id: String,       // 16바이트 hex @ offset 48
}

/// $VOLUME_INFORMATION 파싱 결과.
#[derive(Debug, Clone, Serialize)]
pub struct VolumeInformationData {
    pub major_version: u8,
    pub minor_version: u8,
    pub flags: u16,
}

/// $REPARSE_POINT 파싱 결과.
#[derive(Debug, Clone, Serialize)]
pub struct ReparsePointData {
    pub reparse_tag: u32,
    pub data_length: u16,
    pub data_hex: String,
}

/// $EA 엔트리 하나.
#[derive(Debug, Clone, Serialize)]
pub struct EaEntry {
    pub next_entry_offset: u32,
    pub flags: u8,
    pub name_length: u8,
    pub value_length: u16,
    pub name: String,
    pub value_hex: String,
}

/// $EA 파싱 결과.
#[derive(Debug, Clone, Serialize)]
pub struct EaData {
    pub raw_hex: String,
    pub entries: Vec<EaEntry>,
}

/// $INDEX_ROOT 파싱 결과.
#[derive(Debug, Clone, Serialize)]
pub struct IndexRootData {
    pub attribute_type: u32,
    pub collation_rule: u32,
    pub index_alloc_size: u32,
    pub clusters_per_index: u8,
}

/// $BITMAP 파싱 결과.
#[derive(Debug, Clone, Serialize)]
pub struct BitmapData {
    pub raw_hex: String,
    pub set_bit_count: u64,
}

/// $ATTRIBUTE_LIST 엔트리 하나.
#[derive(Debug, Clone, Serialize)]
pub struct AttributeListEntry {
    pub type_code: u32,
    pub record_length: u16,
    pub name_length: u8,
    pub name_offset: u8,
    pub start_vcn: u64,
    pub base_entry: u64,
    pub base_sequence: u16,
    pub attribute_id: u16,
    pub name: String,
}

/// 속성 하나 — 헤더 전 필드 + 타입별 파싱 내용.
#[derive(Debug, Clone, Serialize)]
pub struct Attribute {
    pub type_code: u32,
    pub type_name: &'static str,
    pub attribute_id: u16,
    pub name: String,
    pub non_resident: bool,
    pub flags: u16,
    /// resident일 때 내용 길이 / non-resident일 때 real_size.
    pub size: u64,
    // non-resident 전용
    pub start_vcn: Option<u64>,
    pub last_vcn: Option<u64>,
    pub allocated_size: Option<u64>,
    pub real_size: Option<u64>,
    pub initialized_size: Option<u64>,
    pub compression_unit: Option<u16>,
    pub data_runs: Vec<DataRun>,
    // 타입별 파싱 (해당 없으면 None)
    pub standard_information: Option<StandardInfo>,
    pub file_name: Option<FileName>,
    pub object_id: Option<ObjectIdData>,
    pub volume_name: Option<String>,
    pub volume_information: Option<VolumeInformationData>,
    pub reparse_point: Option<ReparsePointData>,
    pub ea: Option<EaData>,
    pub index_root: Option<IndexRootData>,
    pub bitmap: Option<BitmapData>,
    pub security_descriptor_hex: Option<String>,
    pub attribute_list: Vec<AttributeListEntry>,
    /// 그 외 resident 속성의 원시 내용(hex). non-resident면 빈 문자열.
    pub resident_data_hex: String,
}

/// $MFT 레코드 하나 — 헤더 + 모든 속성.
#[derive(Debug, Clone, Serialize)]
pub struct MftRecordFull {
    pub record_index: u64,
    pub signature: String,
    pub entry_number: u64,
    pub sequence_number: u16,
    pub log_file_sequence_number: u64,
    pub hard_link_count: u16,
    pub in_use: bool,
    pub is_directory: bool,
    pub base_entry: u64,
    pub base_sequence: u16,
    pub is_extension_record: bool,
    pub used_size: u32,
    pub allocated_size: u32,
    pub fixup_valid: bool,
    pub first_attribute_offset: u16,
    pub flags_raw: u16,
    pub next_attribute_id: u16,
    pub slack_hex: String,
    pub attributes: Vec<Attribute>,
}

fn split_ref(v: u64) -> (u64, u16) {
    (v & 0x0000_FFFF_FFFF_FFFF, (v >> 48) as u16)
}

fn to_hex(data: &[u8]) -> String {
    let mut s = String::with_capacity(data.len() * 2);
    for b in data {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// non-resident 속성의 data run 목록 디코딩 (VCN→LCN, sparse 지원).
fn parse_data_runs(runs: &[u8], start_vcn: u64) -> Vec<DataRun> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    let mut vcn = start_vcn;
    let mut cur_lcn: i64 = 0;
    while pos < runs.len() {
        let header = runs[pos];
        if header == 0 {
            break;
        }
        let len_bytes = (header & 0x0F) as usize;
        let off_bytes = (header >> 4) as usize;
        pos += 1;
        if len_bytes == 0 || pos + len_bytes + off_bytes > runs.len() {
            break;
        }
        // 실행 길이 (부호 없음, LE)
        let mut length: u64 = 0;
        for i in 0..len_bytes {
            length |= (runs[pos + i] as u64) << (8 * i);
        }
        pos += len_bytes;
        // 오프셋 (부호 있음, LE) — 0이면 sparse
        let lcn = if off_bytes == 0 {
            None
        } else {
            let mut off: i64 = 0;
            for i in 0..off_bytes {
                off |= (runs[pos + i] as i64) << (8 * i);
            }
            // 최상위 바이트 부호 확장
            let shift = 64 - off_bytes * 8;
            off = (off << shift) >> shift;
            cur_lcn += off;
            Some(cur_lcn)
        };
        pos += off_bytes;
        out.push(DataRun {
            vcn_start: vcn,
            lcn_start: lcn,
            cluster_count: length,
        });
        vcn += length;
    }
    out
}

fn parse_standard_information(c: &[u8]) -> Option<StandardInfo> {
    if c.len() < 48 {
        return None;
    }
    let big = c.len() >= 72;
    Some(StandardInfo {
        created: filetime_to_str(u64le(c, 0)?),
        modified: filetime_to_str(u64le(c, 8)?),
        mft_modified: filetime_to_str(u64le(c, 16)?),
        accessed: filetime_to_str(u64le(c, 24)?),
        file_attributes: u32le(c, 32)?,
        max_versions: if big { u32le(c, 36) } else { None },
        version: if big { u32le(c, 40) } else { None },
        class_id: if big { u32le(c, 44) } else { None },
        owner_id: if big { u32le(c, 48) } else { None },
        security_id: if big { u32le(c, 52) } else { None },
        quota_charged: if big { u64le(c, 56) } else { None },
        usn: if big { u64le(c, 64) } else { None },
    })
}

fn parse_file_name(c: &[u8]) -> Option<FileName> {
    if c.len() < 66 {
        return None;
    }
    let (parent_entry, parent_sequence) = split_ref(u64le(c, 0)?);
    let name_len = c[64] as usize;
    let ns = c[65];
    let end = (66 + name_len * 2).min(c.len());
    Some(FileName {
        parent_entry,
        parent_sequence,
        created: filetime_to_str(u64le(c, 8)?),
        modified: filetime_to_str(u64le(c, 16)?),
        mft_modified: filetime_to_str(u64le(c, 24)?),
        accessed: filetime_to_str(u64le(c, 32)?),
        alloc_size: u64le(c, 40)?,
        real_size: u64le(c, 48)?,
        flags: u32le(c, 56)?,
        namespace: NS_NAMES.get(ns as usize).unwrap_or(&"WIN32").to_string(),
        name: decode_utf16le(&c[66..end]),
    })
}

fn parse_object_id(c: &[u8]) -> Option<ObjectIdData> {
    if c.len() < 64 {
        return None;
    }
    Some(ObjectIdData {
        object_id: to_hex(&c[0..16]),
        birth_volume_id: to_hex(&c[16..32]),
        birth_object_id: to_hex(&c[32..48]),
        domain_id: to_hex(&c[48..64]),
    })
}

fn parse_volume_information(c: &[u8]) -> Option<VolumeInformationData> {
    if c.len() < 12 {
        return None;
    }
    Some(VolumeInformationData {
        major_version: c[8],
        minor_version: c[9],
        flags: u16le(c, 10).unwrap_or(0),
    })
}

fn parse_reparse_point(c: &[u8]) -> Option<ReparsePointData> {
    if c.len() < 6 {
        return None;
    }
    let reparse_tag = u32le(c, 0).unwrap_or(0);
    let data_length = u16le(c, 4).unwrap_or(0);
    let data_start = 8;
    let data_end = (data_start + data_length as usize).min(c.len());
    Some(ReparsePointData {
        reparse_tag,
        data_length,
        data_hex: to_hex(&c[data_start..data_end]),
    })
}

fn parse_ea(c: &[u8]) -> Option<EaData> {
    let raw_hex = to_hex(c);
    let mut entries = Vec::new();
    let mut pos = 0usize;
    loop {
        if pos + 8 > c.len() {
            break;
        }
        let next_offset = u32le(c, pos).unwrap_or(0);
        let flags = c.get(pos + 4).copied().unwrap_or(0);
        let name_len = c.get(pos + 5).copied().unwrap_or(0);
        let value_len = u16le(c, pos + 6).unwrap_or(0);
        let name_start = pos + 8;
        let name_end = (name_start + name_len as usize).min(c.len());
        let value_start = name_end + 1; // null terminator
        let value_end = (value_start + value_len as usize).min(c.len());

        let name = String::from_utf8(c[name_start..name_end].to_vec()).unwrap_or_default();
        let value_hex = to_hex(&c[value_start..value_end]);

        entries.push(EaEntry {
            next_entry_offset: next_offset,
            flags,
            name_length: name_len,
            value_length: value_len,
            name,
            value_hex,
        });

        if next_offset == 0 {
            break;
        }
        pos += next_offset as usize;
        if pos >= c.len() {
            break;
        }
    }
    Some(EaData { raw_hex, entries })
}

fn parse_index_root(c: &[u8]) -> Option<IndexRootData> {
    if c.len() < 16 {
        return None;
    }
    Some(IndexRootData {
        attribute_type: u32le(c, 0).unwrap_or(0),
        collation_rule: u32le(c, 4).unwrap_or(0),
        index_alloc_size: u32le(c, 8).unwrap_or(0),
        clusters_per_index: c.get(12).copied().unwrap_or(0),
    })
}

fn parse_bitmap(c: &[u8]) -> Option<BitmapData> {
    let raw_hex = to_hex(c);
    let set_bit_count = c
        .iter()
        .flat_map(|&b| (0..8).map(move |i| (b >> i) & 1))
        .filter(|&bit| bit == 1)
        .count() as u64;
    Some(BitmapData {
        raw_hex,
        set_bit_count,
    })
}

fn parse_attribute_list(c: &[u8]) -> Vec<AttributeListEntry> {
    let mut entries = Vec::new();
    let mut pos = 0usize;
    while pos + 26 <= c.len() {
        let type_code = u32le(c, pos).unwrap_or(0);
        if type_code == ATTR_END || type_code == 0 {
            break;
        }
        let record_length = u16le(c, pos + 4).unwrap_or(0);
        if record_length < 26 || pos + record_length as usize > c.len() {
            break;
        }
        let name_length = c.get(pos + 6).copied().unwrap_or(0);
        let name_offset = c.get(pos + 7).copied().unwrap_or(0);
        let start_vcn = u64le(c, pos + 8).unwrap_or(0);
        let (base_entry, base_sequence) = split_ref(u64le(c, pos + 16).unwrap_or(0));
        let attribute_id = u16le(c, pos + 24).unwrap_or(0);

        let name_start = pos + name_offset as usize;
        let name_end = (name_start + name_length as usize * 2).min(c.len());
        let name = if name_length > 0 && name_start <= name_end && name_end <= c.len() {
            decode_utf16le(&c[name_start..name_end])
        } else {
            String::new()
        };

        entries.push(AttributeListEntry {
            type_code,
            record_length,
            name_length,
            name_offset,
            start_vcn,
            base_entry,
            base_sequence,
            attribute_id,
            name,
        });

        pos += record_length as usize;
    }
    entries
}

/// 레코드의 모든 속성을 순회하며 완전 파싱.
fn parse_attributes(record: &[u8], first: usize, used: usize) -> Vec<Attribute> {
    let mut out = Vec::new();
    let limit = if used == 0 {
        record.len()
    } else {
        used.min(record.len())
    };
    let mut pos = first;
    while pos + 8 <= limit {
        let type_code = match u32le(record, pos) {
            Some(v) => v,
            None => break,
        };
        if type_code == ATTR_END || type_code == 0 {
            break;
        }
        let total = u32le(record, pos + 4).unwrap_or(0) as usize;
        if total < 16 || pos + total > limit {
            break;
        }
        let non_resident = record.get(pos + 8).copied().unwrap_or(0) != 0;
        let name_len = record.get(pos + 9).copied().unwrap_or(0) as usize;
        let name_off = u16le(record, pos + 10).unwrap_or(0) as usize;
        let flags = u16le(record, pos + 12).unwrap_or(0);
        let attribute_id = u16le(record, pos + 14).unwrap_or(0);
        let name = if name_len > 0 && pos + name_off + name_len * 2 <= pos + total {
            decode_utf16le(&record[pos + name_off..pos + name_off + name_len * 2])
        } else {
            String::new()
        };

        let mut attr = Attribute {
            type_code,
            type_name: attr_type_name(type_code),
            attribute_id,
            name,
            non_resident,
            flags,
            size: 0,
            start_vcn: None,
            last_vcn: None,
            allocated_size: None,
            real_size: None,
            initialized_size: None,
            compression_unit: None,
            data_runs: Vec::new(),
            standard_information: None,
            file_name: None,
            object_id: None,
            volume_name: None,
            volume_information: None,
            reparse_point: None,
            ea: None,
            index_root: None,
            bitmap: None,
            security_descriptor_hex: None,
            attribute_list: Vec::new(),
            resident_data_hex: String::new(),
        };

        if non_resident {
            let start_vcn = u64le(record, pos + 16).unwrap_or(0);
            attr.start_vcn = Some(start_vcn);
            attr.last_vcn = u64le(record, pos + 24);
            let run_off = u16le(record, pos + 32).unwrap_or(0) as usize;
            attr.allocated_size = u64le(record, pos + 40);
            attr.real_size = u64le(record, pos + 48);
            attr.initialized_size = u64le(record, pos + 56);
            // compression_unit: 속성 헤더 시작 기준 절대 오프셋 34 (run_offset@32 다음)
            if pos + 36 <= record.len() {
                attr.compression_unit = u16le(record, pos + 34);
            }
            attr.size = attr.real_size.unwrap_or(0);
            if run_off > 0 && pos + run_off <= pos + total {
                attr.data_runs = parse_data_runs(&record[pos + run_off..pos + total], start_vcn);
            }
        } else {
            let clen = u32le(record, pos + 16).unwrap_or(0) as usize;
            let coff = u16le(record, pos + 20).unwrap_or(0) as usize;
            attr.size = clen as u64;
            if coff <= total && coff + clen <= total {
                let content = &record[pos + coff..pos + coff + clen];
                match type_code {
                    0x10 => attr.standard_information = parse_standard_information(content),
                    // 0x20: 엔트리 파싱 + 원본 hex도 보존 (손실 없음 — 이전엔 hex가 빠져
                    // 단일 CSV에서 내용이 완전히 사라지는 구멍이었음)
                    0x20 => {
                        attr.attribute_list = parse_attribute_list(content);
                        attr.resident_data_hex = to_hex(content);
                    }
                    0x30 => attr.file_name = parse_file_name(content),
                    0x40 => attr.object_id = parse_object_id(content),
                    0x50 => attr.security_descriptor_hex = Some(to_hex(content)),
                    0x60 => attr.volume_name = Some(decode_utf16le(content)),
                    0x70 => attr.volume_information = parse_volume_information(content),
                    0x90 => attr.index_root = parse_index_root(content),
                    0xB0 => attr.bitmap = parse_bitmap(content),
                    0xC0 => attr.reparse_point = parse_reparse_point(content),
                    0xE0 => attr.ea = parse_ea(content),
                    _ => attr.resident_data_hex = to_hex(content),
                }
            }
        }
        out.push(attr);
        pos += total;
    }
    out
}

/// 고정 크기 레코드 슬롯 1개를 완전 파싱. 'FILE' 서명 없으면 None.
pub fn parse_record_full(raw: &[u8], index: u64, sector: usize) -> Option<MftRecordFull> {
    if raw.len() < 48 || &raw[0..4] != b"FILE" {
        return None;
    }
    let (record, fixup_valid) = apply_usa_fixup(raw, sector);
    let record = record.as_slice();

    let lsn = u64le(record, 8).unwrap_or(0);
    let seq = u16le(record, 16).unwrap_or(0);
    let hard_links = u16le(record, 18).unwrap_or(0);
    let first_attr = u16le(record, 20).unwrap_or(0) as usize;
    let flags = u16le(record, 22).unwrap_or(0);
    let used = u32le(record, 24).unwrap_or(0);
    let allocated = u32le(record, 28).unwrap_or(0);
    let (base_entry, base_seq) = split_ref(u64le(record, 32).unwrap_or(0));
    let header_entry = u32le(record, 44).unwrap_or(index as u32) as u64;
    let entry = if header_entry != 0 || index == 0 {
        header_entry
    } else {
        index
    };
    let next_attr_id = u16le(record, 40).unwrap_or(0);

    // slack 영역: used_size ~ allocated_size
    let slack_start = used as usize;
    let slack_end = allocated as usize;
    let slack_hex = if slack_start < slack_end && slack_end <= record.len() {
        to_hex(&record[slack_start..slack_end])
    } else {
        String::new()
    };

    Some(MftRecordFull {
        record_index: index,
        signature: "FILE".to_string(),
        entry_number: entry,
        sequence_number: seq,
        log_file_sequence_number: lsn,
        hard_link_count: hard_links,
        in_use: flags & 1 != 0,
        is_directory: flags & 2 != 0,
        base_entry,
        base_sequence: base_seq,
        is_extension_record: base_entry != 0,
        used_size: used,
        allocated_size: allocated,
        fixup_valid,
        first_attribute_offset: first_attr as u16,
        flags_raw: flags,
        next_attribute_id: next_attr_id,
        slack_hex,
        attributes: parse_attributes(record, first_attr, used as usize),
    })
}

/// 첫 레코드 헤더로 레코드 크기 감지 (실패 시 1024).
pub fn detect_record_size(data: &[u8]) -> usize {
    if data.len() >= 32 && &data[0..4] == b"FILE" {
        if let Some(sz) = u32le(data, 28) {
            let sz = sz as usize;
            if (512..=8192).contains(&sz) && sz % 512 == 0 {
                return sz;
            }
        }
    }
    DEFAULT_RECORD_SIZE
}

/// 원시 $MFT.bin 전체를 완전 파싱. record_size=0이면 감지.
pub fn parse_all(data: &[u8], record_size: usize) -> Vec<MftRecordFull> {
    let size = if record_size == 0 {
        detect_record_size(data)
    } else {
        record_size
    };
    let mut out = Vec::new();
    let mut idx = 0u64;
    let mut off = 0usize;
    while off + size <= data.len() {
        if let Some(r) = parse_record_full(&data[off..off + size], idx, SECTOR_SIZE) {
            out.push(r);
        }
        idx += 1;
        off += size;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn data_run_decode_basic() {
        // 0x21 0x18 0x34 0x56 : length=0x18(24), offset=0x5634 → LCN=0x5634
        // 0x00 종료
        let runs = [0x21u8, 0x18, 0x34, 0x56, 0x00];
        let r = parse_data_runs(&runs, 0);
        assert_eq!(r.len(), 1);
        assert_eq!(r[0].cluster_count, 24);
        assert_eq!(r[0].lcn_start, Some(0x5634));
        assert_eq!(r[0].vcn_start, 0);
    }

    #[test]
    fn data_run_sparse_and_chain() {
        // run1: 0x11 0x10 0x20 → len16 off+0x20
        // run2: 0x01 0x08      → len8 off_bytes=0 → sparse(LCN None)
        // run3: 0x11 0x10 0xE0 → len16 off-0x20 (부호확장)
        let runs = [0x11u8, 0x10, 0x20, 0x01, 0x08, 0x11, 0x10, 0xE0, 0x00];
        let r = parse_data_runs(&runs, 0);
        assert_eq!(r.len(), 3);
        assert_eq!(r[0].lcn_start, Some(0x20));
        assert_eq!(r[0].vcn_start, 0);
        assert_eq!(r[1].lcn_start, None); // sparse
        assert_eq!(r[1].vcn_start, 16);
        assert_eq!(r[2].lcn_start, Some(0x20 - 0x20)); // 0x20 + (-0x20)
        assert_eq!(r[2].vcn_start, 24);
    }

    #[test]
    fn attribute_struct_compile() {
        // 새 필드들이 모두 초기화 가능한지 확인
        let attr = Attribute {
            type_code: 0x10,
            type_name: "$STANDARD_INFORMATION",
            attribute_id: 0,
            name: String::new(),
            non_resident: false,
            flags: 0,
            size: 0,
            start_vcn: None,
            last_vcn: None,
            allocated_size: None,
            real_size: None,
            initialized_size: None,
            compression_unit: None,
            data_runs: Vec::new(),
            standard_information: None,
            file_name: None,
            object_id: None,
            volume_name: None,
            volume_information: None,
            reparse_point: None,
            ea: None,
            index_root: None,
            bitmap: None,
            security_descriptor_hex: None,
            attribute_list: Vec::new(),
            resident_data_hex: String::new(),
        };
        assert_eq!(attr.type_code, 0x10);
    }

    #[test]
    fn mft_record_struct_compile() {
        // 새 필드들이 모두 초기화 가능한지 확인
        let _rec = MftRecordFull {
            record_index: 0,
            signature: "FILE".to_string(),
            entry_number: 0,
            sequence_number: 0,
            log_file_sequence_number: 0,
            hard_link_count: 0,
            in_use: false,
            is_directory: false,
            base_entry: 0,
            base_sequence: 0,
            is_extension_record: false,
            used_size: 0,
            allocated_size: 0,
            fixup_valid: false,
            first_attribute_offset: 0,
            flags_raw: 0,
            next_attribute_id: 0,
            slack_hex: String::new(),
            attributes: Vec::new(),
        };
    }
}
