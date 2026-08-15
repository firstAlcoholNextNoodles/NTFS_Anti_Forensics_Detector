//! $LogFile 완전 추출 (Layer 1) — 모든 redo/undo op + LSN 체인 + payload.
//! 선별 파서(parse/logfile.rs)가 MFT를 건드리는 op만·타깃만 뽑던 것과 달리,
//! 모든 트랜잭션 레코드를 op 종류 불문 손실 없이 담는다. redo/undo payload는
//! hex로 보존(받는 쪽이 필요 시 재해석). 페이지 경계 스패닝 재조립 포함.

use serde::Serialize;

use crate::raw::bytes::{apply_usa_fixup, u16le, u32le, u64le};

pub const DEFAULT_PAGE_SIZE: usize = 4096;
pub const DEFAULT_DATA_OFFSET: usize = 0x40;
pub const DEFAULT_SECTOR_SIZE: usize = 512;

pub fn op_name(code: u16) -> &'static str {
    match code {
        0x00 => "Noop",
        0x01 => "CompensationLogRecord",
        0x02 => "InitializeFileRecordSegment",
        0x03 => "DeallocateFileRecordSegment",
        0x04 => "WriteEndOfFileRecordSegment",
        0x05 => "CreateAttribute",
        0x06 => "DeleteAttribute",
        0x07 => "UpdateResidentValue",
        0x08 => "UpdateNonresidentValue",
        0x09 => "UpdateMappingPairs",
        0x0A => "DeleteDirtyClusters",
        0x0B => "SetNewAttributeSizes",
        0x0C => "AddIndexEntryRoot",
        0x0D => "DeleteIndexEntryRoot",
        0x0E => "AddIndexEntryAllocation",
        0x0F => "DeleteIndexEntryAllocation",
        0x10 => "WriteEndOfIndexBuffer",
        0x11 => "SetIndexEntryVcnRoot",
        0x12 => "SetIndexEntryVcnAllocation",
        0x13 => "UpdateFileNameRoot",
        0x14 => "UpdateFileNameAllocation",
        0x15 => "SetBitsInNonresidentBitmap",
        0x16 => "ClearBitsInNonresidentBitmap",
        0x17 => "HotFix",
        0x18 => "EndTopLevelAction",
        0x19 => "PrepareTransaction",
        0x1A => "CommitTransaction",
        0x1B => "ForgetTransaction",
        0x1C => "OpenNonresidentAttribute",
        0x1D => "OpenAttributeTableDump",
        0x1E => "AttributeNamesDump",
        0x1F => "DirtyPageTableDump",
        0x20 => "TransactionTableDump",
        _ => "Unknown",
    }
}

/// LSN 윈도 seq 복원용 MFT op 집합 (선별 파서와 동일 근거).
const MFT_OPERATIONS: &[u16] = &[
    0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x09, 0x0B, 0x0C, 0x0D, 0x11, 0x13, 0x25,
];

fn to_hex(d: &[u8]) -> String {
    let mut s = String::with_capacity(d.len() * 2);
    for b in d {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

/// LogFile 트랜잭션 레코드 하나 — 모든 op, LSN 체인, payload.
#[derive(Debug, Clone, Serialize)]
pub struct LogRecordFull {
    pub lsn: u64,
    pub previous_lsn: u64,
    pub undo_next_lsn: u64,
    pub client_id: u32,
    pub record_type: u32,
    pub transaction_id: u32,
    pub flags: u16,
    pub redo_op: u16,
    pub redo_op_name: &'static str,
    pub undo_op: u16,
    pub undo_op_name: &'static str,
    pub mft_cluster_index: u16,
    pub target_vcn: u64,
    pub target_lcn: u64,
    /// MFT op일 때 추정 엔트리 (VCN 산식 또는 Init redo 페이로드).
    pub target_entry: Option<u64>,
    /// LSN 윈도 복원 SequenceNumber (선별 파서와 동일 로직).
    /// Init(0x02) redo의 seq를 기준으로 이 LSN이 속한 수명 윈도의 seq.
    /// 복원 불가(Init 유실 등)면 None → CSV에 빈 값.
    pub target_sequence: Option<u16>,
    pub redo_length: u32,
    pub undo_length: u32,
    pub redo_data_hex: String,
    pub undo_data_hex: String,
    /// 클라이언트 레코드 내 redo 데이터 오프셋.
    pub redo_offset: u16,
    /// 클라이언트 레코드 내 undo 데이터 오프셋.
    pub undo_offset: u16,
    /// 타깃 속성 타입 (클라이언트 오프셋 +18).
    pub target_attribute: u16,
    /// 이어지는 LCN 개수.
    pub lcn_count: u16,
    /// LCN 배열 (클라이언트 오프셋 +24 이후).
    pub target_lcns: Vec<u64>,
    /// 이 레코드가 속한 RCRD 페이지의 0부터 시작하는 인덱스.
    pub page_number: u64,
    /// $LogFile 전체 버퍼 내 이 레코드의 절대 바이트 오프셋.
    pub record_byte_offset: u64,
    /// 레코드의 LFS 헤더 48바이트 원본 hex.
    pub lfs_header_hex: String,
    /// 클라이언트 데이터 길이.
    pub client_data_length: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct Geometry {
    pub page_size: usize,
    pub data_offset: usize,
    pub sector_size: usize,
    pub cluster_size: u64,
    pub record_size: u64,
}

impl Default for Geometry {
    fn default() -> Self {
        Geometry {
            page_size: DEFAULT_PAGE_SIZE,
            data_offset: DEFAULT_DATA_OFFSET,
            sector_size: DEFAULT_SECTOR_SIZE,
            cluster_size: 4096,
            record_size: 1024,
        }
    }
}

/// 손상되었거나 fixup 실패한 페이지 정보.
#[derive(Debug, Clone, Serialize)]
pub struct BadPage {
    pub page_number: u64,
    pub byte_offset: u64,
    pub reason: String,
}

/// RESTART/RSTR 페이지의 RestartArea 주요 필드.
#[derive(Debug, Clone, Serialize)]
pub struct RestartInfo {
    pub current_lsn: u64,
    pub log_clients: u16,
    pub client_free_list: u16,
    pub client_in_use_list: u16,
    pub flags: u16,
    pub seq_number_bits: u32,
    pub restart_area_offset: u16,
}

/// $LogFile 파싱 리포트.
#[derive(Debug, Clone, Serialize)]
pub struct LogParseReport {
    pub total_pages: u64,
    pub valid_pages: u64,
    pub bad_pages: Vec<BadPage>,
    pub restart_pages: u32,
    pub restart: Option<RestartInfo>,
}

fn read_geometry(buf: &[u8], sector: usize) -> (usize, usize) {
    let head = &buf[..buf.len().min(4096)];
    if head.len() < 30 || (&head[0..4] != b"RSTR" && &head[0..4] != b"CHKD") {
        return (DEFAULT_PAGE_SIZE, DEFAULT_DATA_OFFSET);
    }
    let (fixed, _) = apply_usa_fixup(head, sector);
    let Some(ps) = u32le(&fixed, 20) else {
        return (DEFAULT_PAGE_SIZE, DEFAULT_DATA_OFFSET);
    };
    let Some(ro) = u16le(&fixed, 24) else {
        return (DEFAULT_PAGE_SIZE, DEFAULT_DATA_OFFSET);
    };
    let ro = ro as usize;
    let dof = if ro + 40 <= fixed.len() {
        u16le(&fixed, ro + 38).unwrap_or(DEFAULT_DATA_OFFSET as u16) as usize
    } else {
        DEFAULT_DATA_OFFSET
    };
    let mut ps = ps as usize;
    if !(512..=64 * 1024).contains(&ps) || ps % sector != 0 {
        ps = DEFAULT_PAGE_SIZE;
    }
    let dof = if (40..ps).contains(&dof) { dof } else { DEFAULT_DATA_OFFSET };
    (ps, dof)
}

/// RESTART/RSTR 페이지에서 RestartArea 정보 추출.
fn read_restart_info(buf: &[u8], sector: usize) -> Option<RestartInfo> {
    if buf.len() < 30 || (&buf[0..4] != b"RSTR" && &buf[0..4] != b"CHKD") {
        return None;
    }
    let (fixed, _) = apply_usa_fixup(buf, sector);
    let ro = u16le(&fixed, 24)? as usize;
    if ro + 56 > fixed.len() {
        return None;
    }

    // NTFS RESTART_AREA 레이아웃(restart area 시작 기준):
    //  +0  CurrentLsn(u64)  +8 LogClients(u16)  +10 ClientFreeList(u16)
    //  +12 ClientInUseList(u16)  +14 Flags(u16)  +16 SeqNumberBits(u32)
    let current_lsn = u64le(&fixed, ro)?;
    let log_clients = u16le(&fixed, ro + 8)?;
    let client_free_list = u16le(&fixed, ro + 10)?;
    let client_in_use_list = u16le(&fixed, ro + 12)?;
    let flags = u16le(&fixed, ro + 14)?;
    let seq_number_bits = u32le(&fixed, ro + 16)?;

    Some(RestartInfo {
        current_lsn,
        log_clients,
        client_free_list,
        client_in_use_list,
        flags,
        seq_number_bits,
        restart_area_offset: ro as u16,
    })
}

/// 클라이언트 레코드(48바이트 LFS 헤더 제거 후) 파싱 — 모든 op 보존.
/// LFS 헤더 값(LSN 체인·트랜잭션·페이지 위치)을 그대로 넘겨받아 담는다.
#[allow(clippy::too_many_arguments)]
fn parse_client(client: &[u8], geo: &Geometry, lsn: u64, prev: u64, undo_next: u64,
                client_id: u32, record_type: u32, tx_id: u32, flags: u16,
                page_number: u64, record_byte_offset: u64, lfs_header: &[u8], client_data_length: u32) -> Option<LogRecordFull> {
    if client.len() < 32 {
        return None;
    }
    let redo_op = u16le(client, 0)?;
    let undo_op = u16le(client, 2)?;
    let redo_off = u16le(client, 4)?;
    let redo_len = u16le(client, 6)? as usize;
    let undo_off = u16le(client, 8)?;
    let undo_len = u16le(client, 10)? as usize;
    // NTFS 로그 레코드(클라이언트) 레이아웃:
    //  +12 TargetAttribute(u16)  +14 LcnsToFollow(u16)  +20 MftClusterIndex(u16)
    //  +24 TargetVcn(u64)        +32 TargetLcn[](u64 배열)
    let target_attr = u16le(client, 12).unwrap_or(0);
    let lcn_count = u16le(client, 14).unwrap_or(0);
    let cluster_index = u16le(client, 20)?;
    let target_vcn = u64le(client, 24)?;

    let redo_off_usize = redo_off as usize;
    let undo_off_usize = undo_off as usize;
    let redo = client.get(redo_off_usize..redo_off_usize + redo_len).unwrap_or(&[]);
    let undo = client.get(undo_off_usize..undo_off_usize + undo_len).unwrap_or(&[]);

    // target_lcns 파싱 (TargetVcn(+24,u64) 다음 오프셋 +32부터의 u64 배열, lcn_count개).
    let mut target_lcns = Vec::new();
    let lcn_start = 32usize;
    for i in 0..lcn_count as usize {
        let off = lcn_start + i * 8;
        if let Some(lcn) = u64le(client, off) {
            target_lcns.push(lcn);
        } else {
            break;
        }
    }

    let mut target_entry = if MFT_OPERATIONS.contains(&redo_op) {
        // 손상 입력의 거대한 vcn에서도 wrap 없이 안전하게 (saturating).
        let byte_off = target_vcn.saturating_mul(geo.cluster_size)
            .saturating_add((cluster_index as u64).saturating_mul(geo.sector_size as u64));
        Some(byte_off / geo.record_size.max(1))
    } else {
        None
    };
    if redo_op == 0x02 && redo.len() >= 48 && &redo[0..4] == b"FILE" {
        target_entry = Some(u32le(redo, 44).unwrap_or(0) as u64);
    }

    Some(LogRecordFull {
        lsn,
        previous_lsn: prev,
        undo_next_lsn: undo_next,
        client_id,
        record_type,
        transaction_id: tx_id,
        flags,
        redo_op,
        redo_op_name: op_name(redo_op),
        undo_op,
        undo_op_name: op_name(undo_op),
        mft_cluster_index: cluster_index,
        target_vcn,
        target_lcn: target_vcn.saturating_mul(geo.cluster_size),
        target_entry,
        target_sequence: None, // parse_all_with_report 후처리(restore_sequences)에서 복원
        redo_length: redo_len as u32,
        undo_length: undo_len as u32,
        redo_data_hex: to_hex(redo),
        undo_data_hex: to_hex(undo),
        redo_offset: redo_off,
        undo_offset: undo_off,
        target_attribute: target_attr,
        lcn_count,
        target_lcns,
        page_number,
        record_byte_offset,
        lfs_header_hex: to_hex(lfs_header),
        client_data_length,
    })
}

/// 원시 $LogFile.bin 전체 완전 파싱 (모든 op). 페이지 스패닝 재조립 포함. 리포트와 함께 반환.
pub fn parse_all_with_report(buf: &[u8], geo: &Geometry) -> (Vec<LogRecordFull>, LogParseReport) {
    let (page_size, data_offset) = read_geometry(buf, geo.sector_size);
    let geo = Geometry { page_size, data_offset, ..*geo };

    struct Pending { bytes: Vec<u8>, total: usize, lsn: u64, prev: u64, undo_next: u64,
                     client_id: u32, record_type: u32, tx_id: u32, flags: u16,
                     page_number: u64, record_byte_offset: u64, lfs_header: Vec<u8> }
    let mut out = Vec::new();
    let mut pending: Option<Pending> = None;
    let mut off = 0usize;
    let mut page_number = 0u64;
    let mut bad_pages = Vec::new();
    let mut valid_pages = 0u64;
    let mut restart_pages = 0u32;
    let mut restart_info: Option<RestartInfo> = None;

    while off + geo.page_size <= buf.len() {
        let raw = &buf[off..off + geo.page_size];
        let page_byte_offset = off;
        off += geo.page_size;

        if &raw[0..4] != b"RCRD" {
            // RSTR 페이지 확인.
            if &raw[0..4] == b"RSTR" || &raw[0..4] == b"CHKD" {
                restart_pages += 1;
                if restart_info.is_none() {
                    restart_info = read_restart_info(raw, geo.sector_size);
                }
            }
            pending = None;
            page_number += 1;
            continue;
        }

        let (page, valid) = apply_usa_fixup(raw, geo.sector_size);
        if !valid {
            bad_pages.push(BadPage {
                page_number,
                byte_offset: page_byte_offset as u64,
                reason: "USA fixup failed".to_string(),
            });
            pending = None;
            page_number += 1;
            continue;
        }

        valid_pages += 1;
        let eor = u16le(&page, 24).unwrap_or(0) as usize;
        let page_end = if geo.data_offset <= eor && eor <= geo.page_size { eor } else { geo.page_size };

        let mut pos = geo.data_offset;
        if let Some(mut p) = pending.take() {
            let need = p.total - p.bytes.len();
            let avail = page_end.saturating_sub(geo.data_offset);
            let take = need.min(avail);
            p.bytes.extend_from_slice(&page[geo.data_offset..geo.data_offset + take]);
            pos = geo.data_offset + take;
            if p.bytes.len() >= p.total {
                // 재조립 완료된 스패닝 레코드도 client(type 1)만 유효로 처리한다
                // (RCRD 내 type 2는 잔여 데이터 — 위 페이지 내 루프와 동일 기준).
                if p.record_type == 1 {
                    let client = &p.bytes[48..p.total.min(p.bytes.len())];
                    if let Some(r) = parse_client(client, &geo, p.lsn, p.prev, p.undo_next,
                                                  p.client_id, p.record_type, p.tx_id, p.flags,
                                                  p.page_number, p.record_byte_offset, &p.lfs_header, p.total as u32 - 48) {
                        out.push(r);
                    }
                }
            } else {
                pending = Some(p);
                page_number += 1;
                continue;
            }
        }

        while pos + 48 <= page_end {
            let record_start = pos;
            let lsn = u64le(&page, pos).unwrap_or(0);
            let prev = u64le(&page, pos + 8).unwrap_or(0);
            let undo_next = u64le(&page, pos + 16).unwrap_or(0);
            let client_data_len = u32le(&page, pos + 24).unwrap_or(0) as usize;
            let client_id = u32le(&page, pos + 28).unwrap_or(0);
            let record_type = u32le(&page, pos + 32).unwrap_or(0);
            let tx_id = u32le(&page, pos + 36).unwrap_or(0);
            let flags = u16le(&page, pos + 40).unwrap_or(0);
            if lsn == 0 || !(record_type == 1 || record_type == 2) || client_data_len > 128 * 1024 {
                pos += 8;
                continue;
            }
            let total = (48 + client_data_len + 7) & !7;
            if pos + total <= page_end {
                // RCRD 페이지 안에서는 record_type==1(client)만 유효 레코드로 처리한다.
                // 진짜 restart 레코드(type 2)는 RSTR/CHKD 페이지에 있고 read_restart_info로
                // 따로 잡는다. RCRD 안의 record_type==2는 잔여/패딩 데이터라 무시한다
                // (선별 파서·Python 원본과 동일한 프레이밍 — 교차검증 일치).
                if record_type == 1 {
                    let lfs_header = page[record_start..record_start + 48.min(page_end - record_start)].to_vec();
                    let client = &page[pos + 48..pos + 48 + client_data_len];
                    if let Some(r) = parse_client(client, &geo, lsn, prev, undo_next,
                                                  client_id, record_type, tx_id, flags,
                                                  page_number, (page_byte_offset + record_start) as u64,
                                                  &lfs_header, client_data_len as u32) {
                        out.push(r);
                    }
                }
                pos += total;
            } else {
                let lfs_header = page[record_start..record_start + 48.min(page_end - record_start)].to_vec();
                pending = Some(Pending {
                    bytes: page[pos..page_end].to_vec(), total, lsn, prev, undo_next,
                    client_id, record_type, tx_id, flags,
                    page_number,
                    record_byte_offset: (page_byte_offset + record_start) as u64,
                    lfs_header,
                });
                break;
            }
        }

        page_number += 1;
    }

    let report = LogParseReport {
        total_pages: page_number,
        valid_pages,
        bad_pages,
        restart_pages,
        restart: restart_info,
    };
    restore_sequences(&mut out);
    (out, report)
}

/// LSN 윈도 기반 SequenceNumber 복원 (선별 파서 EntryIndex::resolve_seq 이식).
/// InitializeFileRecordSegment(0x02) redo의 FILE 레코드에서 (lsn, seq)를 수집해
/// entry별 수명 윈도를 만들고, 각 레코드의 LSN이 속한 윈도의 seq를 부여한다.
/// 윈도를 못 찾으면(Init 유실 등) None 유지 → CSV에 빈 값.
fn restore_sequences(records: &mut [LogRecordFull]) {
    use std::collections::HashMap;
    // redo_data_hex에서 바이트 오프셋 off의 u16(LE) 읽기.
    fn hex_u16le_at(hex: &str, off: usize) -> Option<u16> {
        let lo = u8::from_str_radix(hex.get(off * 2..off * 2 + 2)?, 16).ok()?;
        let hi = u8::from_str_radix(hex.get(off * 2 + 2..off * 2 + 4)?, 16).ok()?;
        Some(u16::from_le_bytes([lo, hi]))
    }
    // entry → 정렬된 (init_lsn, seq)
    let mut inits: HashMap<u64, Vec<(u64, u16)>> = HashMap::new();
    for r in records.iter() {
        if r.redo_op == 0x02 && r.redo_data_hex.len() >= 36
            && r.redo_data_hex.starts_with("46494c45") // "FILE"
        {
            if let (Some(entry), Some(seq)) = (r.target_entry, hex_u16le_at(&r.redo_data_hex, 16)) {
                inits.entry(entry).or_default().push((r.lsn, seq));
            }
        }
    }
    for v in inits.values_mut() {
        v.sort_unstable();
        v.dedup(); // 순환버퍼 복제 레코드로 동일 (lsn,seq)가 중복 수집되는 것 제거
    }
    for r in records.iter_mut() {
        let Some(entry) = r.target_entry else { continue };
        let Some(windows) = inits.get(&entry) else { continue };
        for (i, &(init_lsn, seq)) in windows.iter().enumerate() {
            let end_lsn = windows.get(i + 1).map(|&(l, _)| l);
            if init_lsn <= r.lsn && end_lsn.map_or(true, |e| r.lsn < e) {
                r.target_sequence = Some(seq);
                break;
            }
        }
    }
}

/// 원시 $LogFile.bin 전체 완전 파싱 (모든 op). 페이지 스패닝 재조립 포함.
pub fn parse_all(buf: &[u8], geo: &Geometry) -> Vec<LogRecordFull> {
    let (records, _) = parse_all_with_report(buf, geo);
    records
}

/// 정규화 테이블 행 — log_record (payload hex 제외한 평탄 뷰).
#[derive(Debug, Serialize)]
pub struct LogRow {
    pub lsn: u64,
    pub previous_lsn: u64,
    pub undo_next_lsn: u64,
    pub transaction_id: u32,
    pub record_type: u32,
    pub redo_op: u16,
    pub redo_op_name: String,
    pub undo_op: u16,
    pub undo_op_name: String,
    pub target_entry: Option<u64>,
    pub target_vcn: u64,
    pub redo_length: u32,
    pub undo_length: u32,
}

pub fn to_table(records: &[LogRecordFull]) -> Vec<LogRow> {
    records
        .iter()
        .map(|r| LogRow {
            lsn: r.lsn,
            previous_lsn: r.previous_lsn,
            undo_next_lsn: r.undo_next_lsn,
            transaction_id: r.transaction_id,
            record_type: r.record_type,
            redo_op: r.redo_op,
            redo_op_name: r.redo_op_name.to_string(),
            undo_op: r.undo_op,
            undo_op_name: r.undo_op_name.to_string(),
            target_entry: r.target_entry,
            target_vcn: r.target_vcn,
            redo_length: r.redo_length,
            undo_length: r.undo_length,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn op_names_cover_all() {
        assert_eq!(op_name(0x02), "InitializeFileRecordSegment");
        assert_eq!(op_name(0x0E), "AddIndexEntryAllocation");
        assert_eq!(op_name(0xFF), "Unknown");
    }

    #[test]
    fn geometry_default_without_rstr() {
        assert_eq!(read_geometry(&[0u8; 8192], DEFAULT_SECTOR_SIZE),
                   (DEFAULT_PAGE_SIZE, DEFAULT_DATA_OFFSET));
    }
}
