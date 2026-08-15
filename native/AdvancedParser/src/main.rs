//! 완전 파서 실행 도구 — $MFT/$UsnJrnl/$LogFile을 손실 없이 파싱해
//! 제1정규형 단일 CSV 3개(mft.csv / usn.csv / logfile.csv)로 내보낸다.
//!
//! 자식표(속성·data run·extent·target LCN)는 부모와 조인해 평탄화한다.
//! 부모 필드가 자식 행마다 반복(비정규화)되지만 모든 셀이 원자값이라 1NF를 만족한다.
//!
//! 사용: ntfs_af_full <MFT.bin|-> <J.bin|-> <LogFile.bin|-> <출력폴더>
//! 출력: mft.csv / usn.csv / logfile.csv (+ logfile_report.csv)

use std::fs::{self, File};
use std::io::{BufWriter, Write};
use std::path::Path;

use ntfs_af_full::parse::{logfile, mft, usn};

/// RFC 4180 CSV 필드 인코딩: 콤마/따옴표/개행이 있으면 따옴표로 감싸고
/// 내부 따옴표는 "" 로 이스케이프한다. 원문 바이트를 변형하지 않는다.
/// (이전 구현은 콤마→세미콜론 치환이라 JSON·파일명 원문이 변형되는 문제가 있었음)
fn e(s: &str) -> String {
    if s.contains(',') || s.contains('"') || s.contains('\n') || s.contains('\r') {
        format!("\"{}\"", s.replace('"', "\"\""))
    } else {
        s.to_string()
    }
}
fn ou<T: ToString>(v: Option<T>) -> String {
    v.map(|x| x.to_string()).unwrap_or_default()
}

type W = BufWriter<File>;
fn open(out: &Path, name: &str) -> std::io::Result<W> {
    Ok(BufWriter::new(File::create(out.join(name))?))
}

fn main() {
    let a: Vec<String> = std::env::args().collect();
    if a.len() < 5 {
        eprintln!("사용: ntfs_af_full <MFT.bin|-> <J.bin|-> <LogFile.bin|-> <출력폴더>");
        eprintln!("  출력: 제1정규형 단일 CSV 3개 (mft.csv / usn.csv / logfile.csv)");
        std::process::exit(2);
    }
    if let Err(err) = run(&a[1], &a[2], &a[3], Path::new(&a[4])) {
        eprintln!("오류: {err}");
        std::process::exit(1);
    }
}

fn run(mft_p: &str, j_p: &str, lf_p: &str, out: &Path) -> std::io::Result<()> {
    fs::create_dir_all(out)?;
    if mft_p != "-" { write_mft_single(&fs::read(mft_p)?, out)?; }
    if j_p != "-" { write_usn_single(&fs::read(j_p)?, out)?; }
    if lf_p != "-" { write_logfile_single(&fs::read(lf_p)?, out)?; }
    Ok(())
}

/// 속성 타입별 파싱 결과를 손실 없이 JSON 문자열로 (해당 없으면 None).
fn attribute_detail_json(a: &mft::Attribute) -> Option<String> {
    macro_rules! j { ($v:expr) => { serde_json::to_string($v).ok() } }
    if let Some(v) = &a.object_id { return j!(v); }
    if let Some(v) = &a.volume_name { return j!(v); }
    if let Some(v) = &a.volume_information { return j!(v); }
    if let Some(v) = &a.reparse_point { return j!(v); }
    if let Some(v) = &a.ea { return j!(v); }
    if let Some(v) = &a.index_root { return j!(v); }
    if let Some(v) = &a.bitmap { return j!(v); }
    if let Some(v) = &a.security_descriptor_hex { return j!(v); }
    None
}

/// MFT: 레코드⋈속성⋈data_run + 속성별 $SI/$FN/타입상세 → mft.csv 1개.
fn write_mft_single(data: &[u8], out: &Path) -> std::io::Result<()> {
    let recs = mft::parse_all(data, 0);
    let mut w = open(out, "mft.csv")?;
    writeln!(w, "entry_number,sequence_number,record_index,signature,log_file_sequence_number,hard_link_count,in_use,is_directory,base_entry,base_sequence,is_extension_record,used_size,allocated_size,fixup_valid,first_attribute_offset,flags_raw,next_attribute_id,attribute_count,slack_hex,attr_attribute_id,attr_type_code,attr_type_name,attr_name,attr_non_resident,attr_flags,attr_size,attr_start_vcn,attr_last_vcn,attr_allocated_size,attr_real_size,attr_initialized_size,attr_compression_unit,attr_data_run_count,attr_resident_data_hex,attr_attribute_list_json,run_run_index,run_vcn_start,run_lcn_start,run_cluster_count,si_created,si_modified,si_mft_modified,si_accessed,si_file_attributes,si_max_versions,si_version,si_class_id,si_owner_id,si_security_id,si_quota_charged,si_usn,fn_parent_entry,fn_parent_sequence,fn_namespace,fn_name,fn_created,fn_modified,fn_mft_modified,fn_accessed,fn_alloc_size,fn_real_size,fn_flags,det_type_name,det_detail_json")?;
    for r in &recs {
        let rec: Vec<String> = vec![
            r.entry_number.to_string(), r.sequence_number.to_string(), r.record_index.to_string(),
            e(&r.signature), r.log_file_sequence_number.to_string(), r.hard_link_count.to_string(),
            (r.in_use as u8).to_string(), (r.is_directory as u8).to_string(), r.base_entry.to_string(),
            r.base_sequence.to_string(), (r.is_extension_record as u8).to_string(), r.used_size.to_string(),
            r.allocated_size.to_string(), (r.fixup_valid as u8).to_string(), r.first_attribute_offset.to_string(),
            r.flags_raw.to_string(), r.next_attribute_id.to_string(), r.attributes.len().to_string(), e(&r.slack_hex),
        ];
        // 속성이 하나도 파싱되지 않은 레코드(손상 등)도 레코드 행은 남긴다.
        // (usn/logfile의 빈 자식 1행 패턴과 동일 — 이전엔 레코드가 통째로 소실됐음)
        if r.attributes.is_empty() {
            let blanks: Vec<String> = vec![String::new(); 45]; // attr15+al1+run4+si12+fn11+det2
            let row: Vec<String> = rec.iter().chain(blanks.iter()).cloned().collect();
            writeln!(w, "{}", row.join(","))?;
        }
        for a in &r.attributes {
            // $ATTRIBUTE_LIST 파싱 엔트리(9필드×N)를 온전한 JSON으로 보존.
            let al_json: String = if a.attribute_list.is_empty() {
                String::new()
            } else {
                e(&serde_json::to_string(&a.attribute_list).unwrap_or_default())
            };
            let attr: Vec<String> = vec![
                a.attribute_id.to_string(), a.type_code.to_string(), a.type_name.to_string(), e(&a.name),
                (a.non_resident as u8).to_string(), a.flags.to_string(), a.size.to_string(),
                ou(a.start_vcn), ou(a.last_vcn), ou(a.allocated_size), ou(a.real_size), ou(a.initialized_size),
                ou(a.compression_unit), a.data_runs.len().to_string(), e(&a.resident_data_hex),
                al_json,
            ];
            let si: Vec<String> = if let Some(s) = &a.standard_information {
                vec![ e(&s.created), e(&s.modified), e(&s.mft_modified), e(&s.accessed),
                    s.file_attributes.to_string(), ou(s.max_versions), ou(s.version), ou(s.class_id),
                    ou(s.owner_id), ou(s.security_id), ou(s.quota_charged), ou(s.usn) ]
            } else { vec![String::new(); 12] };
            let fnm: Vec<String> = if let Some(f) = &a.file_name {
                vec![ f.parent_entry.to_string(), f.parent_sequence.to_string(), e(&f.namespace), e(&f.name),
                    e(&f.created), e(&f.modified), e(&f.mft_modified), e(&f.accessed),
                    f.alloc_size.to_string(), f.real_size.to_string(), f.flags.to_string() ]
            } else { vec![String::new(); 11] };
            let det: Vec<String> = if let Some(j) = attribute_detail_json(a) {
                vec![ a.type_name.to_string(), e(&j) ]
            } else { vec![String::new(); 2] };
            let runs: Vec<Vec<String>> = if a.data_runs.is_empty() {
                vec![vec![String::new(); 4]]
            } else {
                a.data_runs.iter().enumerate().map(|(i, dr)|
                    vec![ i.to_string(), dr.vcn_start.to_string(), ou(dr.lcn_start), dr.cluster_count.to_string() ]
                ).collect()
            };
            for run in &runs {
                let row: Vec<String> = rec.iter().chain(attr.iter()).chain(run.iter())
                    .chain(si.iter()).chain(fnm.iter()).chain(det.iter()).cloned().collect();
                writeln!(w, "{}", row.join(","))?;
            }
        }
    }
    w.flush()?;
    Ok(())
}

/// USN: usn⋈extent → usn.csv 1개.
fn write_usn_single(data: &[u8], out: &Path) -> std::io::Result<()> {
    let recs = usn::parse_all(data);
    let mut w = open(out, "usn.csv")?;
    writeln!(w, "usn,major_version,minor_version,record_length,record_byte_offset,entry_number,sequence_number,parent_entry_number,parent_sequence_number,file_reference_hex,parent_reference_hex,v3_entry_number,v3_sequence_number,timestamp,reason,reason_names,source_info,source_info_names,security_id,file_attributes,file_name,file_name_length,file_name_offset,remaining_extents,number_of_extents,extent_size,extent_count,raw_record_hex,ext_extent_index,ext_offset,ext_length")?;
    for r in &recs {
        let base: Vec<String> = vec![
            r.usn.to_string(), r.major_version.to_string(), r.minor_version.to_string(),
            r.record_length.to_string(), r.record_byte_offset.to_string(),
            ou(r.entry_number), ou(r.sequence_number), ou(r.parent_entry_number), ou(r.parent_sequence_number),
            e(&r.file_reference_hex), e(&r.parent_reference_hex), ou(r.v3_entry_number), ou(r.v3_sequence_number),
            e(&r.timestamp), r.reason.to_string(), e(&r.reason_names.join("|")), r.source_info.to_string(),
            e(&r.source_info_names.join("|")), r.security_id.to_string(), r.file_attributes.to_string(),
            e(&r.file_name), r.file_name_length.to_string(), r.file_name_offset.to_string(),
            ou(r.remaining_extents), ou(r.number_of_extents), ou(r.extent_size), r.extents.len().to_string(),
            e(&r.raw_record_hex),
        ];
        let exts: Vec<Vec<String>> = if r.extents.is_empty() {
            vec![vec![String::new(); 3]]
        } else {
            r.extents.iter().enumerate().map(|(i, x)|
                vec![ i.to_string(), x.offset.to_string(), x.length.to_string() ]).collect()
        };
        for ext in &exts {
            let row: Vec<String> = base.iter().chain(ext.iter()).cloned().collect();
            writeln!(w, "{}", row.join(","))?;
        }
    }
    w.flush()?;
    Ok(())
}

/// LogFile: logfile⋈target_lcn → logfile.csv 1개.
/// 파서가 트랜잭션(record_byte_offset)별로 target_lcn을 직접 붙이므로 카티전 중복이 없다.
/// 파일 전체 요약(페이지·restart)은 report_* 컬럼으로 모든 행에 동일하게 반복 수록한다.
fn write_logfile_single(data: &[u8], out: &Path) -> std::io::Result<()> {
    let (recs, report) = logfile::parse_all_with_report(data, &logfile::Geometry::default());
    let mut w = open(out, "logfile.csv")?;
    writeln!(w, "lsn,previous_lsn,undo_next_lsn,client_id,record_type,transaction_id,flags,redo_op,redo_op_name,undo_op,undo_op_name,mft_cluster_index,target_vcn,target_lcn,target_entry,target_sequence,target_attribute,redo_offset,undo_offset,redo_length,undo_length,lcn_count,page_number,record_byte_offset,client_data_length,redo_data_hex,undo_data_hex,lfs_header_hex,tlcn_lcn_index,tlcn_lcn,report_total_pages,report_valid_pages,report_bad_page_count,report_restart_pages,report_restart_current_lsn,report_restart_log_clients,report_restart_client_free_list,report_restart_client_in_use_list,report_restart_flags,report_restart_seq_number_bits,report_restart_area_offset")?;
    // 파일 전체 요약 컬럼(모든 행 공통)
    let (rl, rlc, rcf, rciu, rf, rsb, rao) = match &report.restart {
        Some(r) => (r.current_lsn.to_string(), r.log_clients.to_string(),
                    r.client_free_list.to_string(), r.client_in_use_list.to_string(),
                    r.flags.to_string(), r.seq_number_bits.to_string(), r.restart_area_offset.to_string()),
        None => (String::new(), String::new(), String::new(), String::new(),
                 String::new(), String::new(), String::new()),
    };
    let rep: Vec<String> = vec![
        report.total_pages.to_string(), report.valid_pages.to_string(), report.bad_pages.len().to_string(),
        report.restart_pages.to_string(), rl, rlc, rcf, rciu, rf, rsb, rao,
    ];
    for r in &recs {
        let base: Vec<String> = vec![
            r.lsn.to_string(), r.previous_lsn.to_string(), r.undo_next_lsn.to_string(), r.client_id.to_string(),
            r.record_type.to_string(), r.transaction_id.to_string(), r.flags.to_string(), r.redo_op.to_string(),
            r.redo_op_name.to_string(), r.undo_op.to_string(), r.undo_op_name.to_string(), r.mft_cluster_index.to_string(),
            r.target_vcn.to_string(), r.target_lcn.to_string(), ou(r.target_entry), ou(r.target_sequence), r.target_attribute.to_string(),
            r.redo_offset.to_string(), r.undo_offset.to_string(), r.redo_length.to_string(), r.undo_length.to_string(),
            r.lcn_count.to_string(), r.page_number.to_string(), r.record_byte_offset.to_string(), r.client_data_length.to_string(),
            e(&r.redo_data_hex), e(&r.undo_data_hex), e(&r.lfs_header_hex),
        ];
        let tls: Vec<Vec<String>> = if r.target_lcns.is_empty() {
            vec![vec![String::new(); 2]]
        } else {
            r.target_lcns.iter().enumerate().map(|(i, lcn)|
                vec![ i.to_string(), lcn.to_string() ]).collect()
        };
        for tl in &tls {
            let row: Vec<String> = base.iter().chain(tl.iter()).chain(rep.iter()).cloned().collect();
            writeln!(w, "{}", row.join(","))?;
        }
    }
    w.flush()?;
    Ok(())
}
