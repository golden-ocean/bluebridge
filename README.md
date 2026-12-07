# BlueBridge

Sync Bluetooth pairing keys between **Windows 11** and **Debian** when both systems share the
same Bluetooth adapter (same MAC). Without a tool like this, re-pairing a keyboard, mouse or
headset in one system invalidates the keys stored by the other, so you have to pair again after
every reboot.

- Single self-contained executable (GUI, [egui](https://github.com/emilk/egui) / `eframe`, no WebView),
  plus a very thin CLI for testing and debugging.
- Bidirectional: Windows → Linux and Linux → Windows.
- **No network access, no telemetry.** Data moves through a file on a shared partition (or a
  manually picked file, e.g. on a USB stick).
- The GUI runs with normal user privileges. System-level reads/writes are performed by a
  privileged helper process that is started only for the seconds it is needed.

[中文说明 / Chinese README](README.zh-CN.md)

---

## Project status — read this first

**This is pre-alpha software. It has not been validated on real hardware yet.**

| Area | Status |
| --- | --- |
| Data model, export format v1, `age` passphrase encryption | Implemented, unit-tested |
| BlueZ `info` parsing/writing, backup, atomic write, rollback, dry-run | Implemented, tested against temporary directories |
| Windows registry abstraction, conversion, write plan, rollback, dry-run | Implemented and tested through `FakeRegistry` |
| Windows real registry backend (`bb-windows/src/real.rs`, `winreg`) | Type-checked, clippy-clean and cross-linked into `.exe` **from Linux**; runtime behaviour still needs a real Windows machine |
| **Windows privilege elevation (UAC) + IPC** | **Not implemented.** The Windows side cannot read or write `BTHPORT` through the GUI yet |
| GUI shell (`bb-gui/src/view.rs`, `eframe` 0.38) | Compiles, links and passes `clippy -D warnings` on Linux; **not yet run on real hardware** |
| BLE byte order (ERand / EDIV / IRK / CSRK) | **Unverified** — blocked behind explicit policy switches; use `bluebridge-cli probe` to decide |
| Address drift (±1) | **Unverified** — manual mapping only, never automatic |
| `bluetoothd` write timing | **Unverified** — currently writes directly, then verifies and rolls back on mismatch |
| macOS | Not implemented (compile check only) |
| `cargo deny check` | Runs green (advisories / bans / licenses / sources), no warnings |

All unverified items are tracked in [`docs/formats.md`](docs/formats.md) section 6 (V1–V12) and
[`docs/compat.md`](docs/compat.md). Unverified behaviour is **never guessed**: the code either
requires an explicit policy or returns a `NeedsVerification` error.

---

## How it works

```
        Windows 11                                  Debian
 ┌──────────────────────┐                  ┌──────────────────────┐
 │ BTHPORT\Parameters\   │                  │ /var/lib/bluetooth/  │
 │   Keys\<adapter>\...  │                  │   <adapter>/<dev>/info│
 └──────────┬───────────┘                  └──────────┬───────────┘
            │ bb-windows                              │ bb-bluez
            └──────────────► bb-core ◄────────────────┘
                       (model, conversions,
                        export format, crypto)
                               │
                        bb-transfer (Transport)
                               │
              ┌────────────────┴────────────────┐
              │  shared NTFS partition / USB     │
              │  bluebridge-<MAC>-<stamp>.bbexp  │
              └─────────────────────────────────┘
```

| Crate | Responsibility |
| --- | --- |
| `bb-core` | Platform-independent model, hex/byte/decimal conversions, export file format, `age` encryption, manual address mapping, key fingerprints. Must build and test on any platform. |
| `bb-bluez` | BlueZ `info` lossless parsing and writing, backup, atomic write, restore, dry-run (Linux). |
| `bb-windows` | Registry reader/writer traits, `FakeRegistry`, layout, conversion, write plan, rollback, dry-run, fast-startup detection. `real.rs` is `cfg(windows)` only. |
| `bb-transfer` | `Transport` trait with `SharedFileTransport` and `ManualFileTransport`; file-name whitelist; fingerprints for TOCTOU re-checking. |
| `bb-helper` | Privileged helper protocol (6 minimal operations). Invoked as `--helper` of the *same* executable; keys travel over stdin/stdout pipes and never touch disk. |
| `bb-gui` | Wizard state machine (testable without a UI), i18n (English + Chinese), CJK font detection, `egui` shell. |
| `bb-cli` | Thin CLI: `probe` and `--helper`. |

---

## Requirements

- Rust **1.99.1** (pinned by `rust-toolchain.toml`; MSRV 1.99, edition 2024).
- **Linux**: BlueZ (`/var/lib/bluetooth`), `pkexec` (polkit) for privileged access, and the usual
  X11/Wayland libraries needed by `eframe`.
- **Windows**: no extra runtime dependency. Administrator/SYSTEM rights are needed to read and
  write `BTHPORT` — see the limitation above.
- A partition both systems can read and write (NTFS is the default assumption) for the export file.

## Build

```bash
cargo build --release
# produces: target/release/bluebridge        (GUI)
#           target/release/bluebridge-cli    (CLI)
```

### Cross-compiling the Windows binaries from Linux

`cargo check` / `clippy` need no linker, but producing `.exe` files does. With mingw-w64 installed:

```bash
rustup target add x86_64-pc-windows-gnu
CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER=x86_64-w64-mingw32-gcc \
RUSTFLAGS="-C target-feature=+crt-static" \
cargo build --release --target x86_64-pc-windows-gnu -p bb-gui -p bb-cli
```

`+crt-static` links the mingw runtime statically, so the resulting `.exe` files depend only on
Windows system DLLs — nothing like `libgcc_s_seh-1.dll` or `libwinpthread-1.dll` has to be shipped.
The binaries are unsigned, so SmartScreen will warn on first run.

### Testing on Windows before UAC elevation exists

Windows elevation + named-pipe IPC is not implemented yet, so the GUI's environment check fails by
default. To exercise the real read/write path today, open an **elevated** terminal and start the
GUI with `bluebridge.exe --no-elevation`: the helper then runs with your current (elevated)
privileges. `bluebridge-cli.exe probe` works the same way in an elevated terminal.

Development checks (the same commands CI runs):

```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo test --workspace --locked
cargo deny check
```

---

## Usage

### GUI

The wizard has seven steps:

1. **Environment check** — privileges, adapter MAC, Windows fast startup, BitLocker, NTFS
   hibernation lock, `bluetoothd` status. Problems are reported as warnings and guidance; the
   wizard does not abort.
2. **Direction** — export from this system, or import into this system.
3. **Devices** — pick which devices to transfer. For imports you also select the export file,
   optionally set a passphrase, add explicit address mappings, and compute key fingerprints.
4. **Preview (dry-run)** — shows exactly which registry values / `info` keys would change.
   A dry-run performs **zero writes**: no backup, no temporary file, no mtime change.
5. **Confirm**.
6. **Apply** — backup first, atomic write, verify, automatic rollback on failure.
7. **Next steps** — what to do after rebooting into the other system.

Typical flow for Windows → Linux:

1. In Windows, export to a file on the shared partition (optionally with a passphrase).
2. Reboot into Debian, choose *import*, select that file, preview, confirm.
3. The import is rejected if the adapter MAC in the file does not match the local adapter.

The export file name is `bluebridge-<adapter MAC>-<YYYYmmdd>T<HHMMSS>Z[-N].bbexp`; it is created
with `0600` permissions and never overwrites an existing file.

### CLI

```bash
# Key fingerprints (irreversible, contain no key material).
# Run on both systems and compare line by line to decide the byte-order policy (V3).
pkexec bluebridge-cli probe              # Debian
bluebridge-cli probe                     # Windows (in an elevated shell)

# Privileged helper mode (normally started by the GUI, useful for debugging).
printf '%s' "$REQUEST_JSON" | pkexec bluebridge-cli --helper
```

Fingerprints are not keys, but they are still sensitive: they are enough to confirm whether two
keys are equal. Do not paste them into public issues.

---

## Security model

- **Keys never appear in logs, errors, `Debug` output, panics or test snapshots.** Key types wipe
  themselves on drop and print a redacted `Debug`.
- **Paths and registry key names are constructed only from validated MAC addresses.** Free text
  such as device names never takes part in path building; export file names are whitelist-checked.
- **The privileged helper accepts no paths at all** — only MACs, export data and conversion
  policies. It builds registry paths and BlueZ directories itself from a fixed layout, validates
  the export (structure + digest + adapter MAC) before writing, and exits after a single request.
- **Read-only operations do not share a code path with writes.** On the registry side the preview
  function is constrained at the type level (it cannot obtain a writer); on the BlueZ side the
  dry-run is verified by a recursive filesystem-snapshot test.
- **Backup, atomic write, verification, rollback.** Every write step registers its inverse; a
  failure rolls back in reverse order and the report distinguishes "rolled back" from
  "rollback failed".
- **Imported data is untrusted**: `deny_unknown_fields`, range checks, text sanitisation,
  `kind`/key consistency, duplicate detection, format version ceiling, payload digest.
- The digest in the export file detects truncation and accidental modification. It is **not**
  authentication — anyone who can edit the file can also recompute the digest.
- No `unsafe` in the workspace (`unsafe_code = "deny"`); library crates deny `unwrap`/`expect`
  outside tests.

See [`AGENTS.md`](AGENTS.md) for the full set of hard rules and [`docs/formats.md`](docs/formats.md)
for the format and field mapping.

---

## Compatibility

Real-hardware results are collected in [`docs/compat.md`](docs/compat.md). It is currently a
template — no device has been verified yet.

## License

BlueBridge is licensed under the [MIT License](LICENSE).

Third-party notices: the GUI links `eframe`/`egui`, whose embedded default fonts are licensed
`(MIT OR Apache-2.0) AND OFL-1.1 AND Ubuntu-font-1.0`. When you redistribute a binary, keep the
font attribution and license texts with it — the release workflow collects the license files of
every dependency into `third-party-licenses/` inside each archive.

`age` is currently at 0.13, whose documentation states that versions before 1.0 are for testing
only. This is a known risk of choosing `age`; upgrading to a 1.0 release should be evaluated
separately because it may affect API and file-format compatibility.
