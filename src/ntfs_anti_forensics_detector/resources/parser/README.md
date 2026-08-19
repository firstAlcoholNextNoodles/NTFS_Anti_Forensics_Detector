# Bundled parser binaries

`scripts/build_parser.py` creates one directory per Rust target triple here:

```text
parser/
└── aarch64-apple-darwin/
    ├── manifest.json
    └── ntfs_af_full
```

The Python runtime selects only the directory matching the current OS and CPU,
then verifies the executable SHA-256 recorded in `manifest.json` before running it.
