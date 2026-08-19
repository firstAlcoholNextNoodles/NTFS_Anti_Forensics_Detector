# NTFS_Anti_Forensics_Detector

## Rust parser binary integration

Build the parser for the current OS and CPU, then install it into the Python
package resources with a SHA-256 manifest:

```shell
python3 scripts/build_parser.py
```

Cross-target builds can specify a Rust target that is already installed:

```shell
python3 scripts/build_parser.py --target x86_64-unknown-linux-gnu
```

The `Build parser binaries` GitHub Actions workflow builds and tests native
bundles for Linux x86-64, Windows x86-64, macOS Arm64, and macOS x86-64. Each
artifact is uploaded as a tar.gz so executable permissions survive download.
After all four builds pass, the workflow assembles them into one installable
Python wheel; the runtime loads only the bundle matching the host platform.

Run the verified binary from Python without invoking a shell:

```python
from ntfs_anti_forensics_detector.parsing import run_parser

result = run_parser(
    mft_path="/evidence/$MFT",
    j_path="/evidence/$J",
    logfile_path="/evidence/$LogFile",
    output_directory="/analysis/parsed",
)
```

The output directory must not already exist. It becomes visible only after all
three CSV headers pass the parser contract and the input size/SHA-256 values are
unchanged after parsing.

## Packaged model bundles

The Hiding, Wiping, and Timestomping model bundles are included in the wheel as
package resources. Resolve a bundle through the integrity-checking context
manager before passing its files to a model Adapter:

```python
from ntfs_anti_forensics_detector.detectors import open_packaged_model_bundle

with open_packaged_model_bundle("hiding") as bundle:
    print(bundle.model_path)
    print(bundle.feature_names)
```

The resolver validates the manifest, Feature order, preprocessing contract, and
SHA-256 values without deserializing the model.

Run the three file-level model Adapters sequentially with one Feature Parquet
per detector:

```python
from pathlib import Path

from ntfs_anti_forensics_detector.detectors import (
    ModelParquetInputs,
    run_model_inference,
)

result = run_model_inference(
    ModelParquetInputs(
        hiding=Path("features/hiding.parquet"),
        wiping=Path("features/wiping.parquet"),
        timestomping=Path("features/timestomping.parquet"),
    )
)
```

Each successful row retains `analysis_id`, `entry_number`, `sequence_number`,
and `filename`, and its label is the model's validated 0/1 output. A zero-row
Parquet fails only its detector; the other models continue in Hiding, Wiping,
Timestomping order.
