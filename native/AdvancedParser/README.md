# 완전 NTFS 파서 (ntfs_af_full)

NTFS 안티포렌식 분석용 파서. `$MFT` / `$UsnJrnl:$J` / `$LogFile`을
**손실 없이 전부 파싱**해 아티팩트당 1개, 총 **3개의 제1정규형(1NF) CSV**로 출력한다.

## 설계 원칙
1. **손실 없음** — 원본 바이트 보존(hex 컬럼)까지 전부 추출
2. **1NF 단일표** — 중첩(1:N)은 부모 필드를 자식 행마다 반복해 평탄화. 모든 셀이 원자값
3. **원시값+해석** — 비트플래그·op 코드는 원시값과 해석 이름을 함께 보존

## 빌드
```
cargo build --release
```

## 실행
```
ntfs_af_full <MFT.bin> <UsnJrnl_J.bin> <LogFile.bin> <출력폴더>
```
- 입력 순서 고정: MFT → UsnJrnl:$J → LogFile → 출력폴더
- 없는 아티팩트는 그 자리에 `-` 를 넣으면 건너뜀
- 성공 시 콘솔 출력 없음(오류 시에만 메시지), 출력폴더에 CSV 3개만 생성

## 출력 (1NF 단일 CSV 3개)
| 파일 | 컬럼 | 구성 |
|---|---|---|
| **mft.csv** | 64 | 레코드 헤더 19 + 속성(attr_) 16 + data run(run_) 4 + $SI(si_) 12 + $FN(fn_) 11 + 타입상세(det_) 2 |
| **usn.csv** | 31 | 이벤트 28 + V4 extent(ext_) 3 |
| **logfile.csv** | 41 | 트랜잭션 28 + target LCN(tlcn_) 2 + 파일요약(report_) 11 |

- 조인 키: MFT `(entry_number, sequence_number[, attr_attribute_id])` · USN `(usn)` · LogFile `(record_byte_offset)`
- LogFile은 순환버퍼 특성상 lsn이 중복될 수 있어 `record_byte_offset`이 진짜 고유키.
  파서가 트랜잭션별로 target LCN을 직접 내장하므로 카티전 중복이 없다.
- `report_*` 컬럼은 파일 전체 요약(페이지 통계·restart 정보)으로 모든 행에 동일 값 반복.
  `report_valid_pages/report_total_pages` 비율은 포맷·와이핑 흔적 지표로 활용 가능.
- `target_sequence`: Init(0x02) redo 페이로드 기반 LSN 윈도 복원 SequenceNumber.
  같은 entry의 재사용 수명을 구분(삭제 전 파일 vs 재사용 파일). 복원 불가(Init 유실)면 빈 값.

## 검증
- 정규화 12표 기준 출력과 교차검증: 개수·값 완전 일치 (MFT/USN/LogFile 무손실)
- 오프셋 정합성 감사: RestartArea·LogFile client·MFT compression_unit 표준 오프셋 준수
- `cargo clippy -- -D warnings` clean, 테스트 통과
