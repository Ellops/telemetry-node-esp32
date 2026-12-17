# Telemetry Node — Embedded Rust ESP32-C3 (`#![no_std]` + `Embassy`)

An **Embedded Rust `#![no_std]` IoT telemetry node** for the **ESP32-C3** (`riscv32imc-unknown-none-elf`), paired with a zero-allocation wire codec and host TCP simulator, built to stream **`TGW1` binary frames** directly into [`Ellops/telemetry-gateway`](https://github.com/Ellops/telemetry-gateway).

---

## Architecture

```mermaid
flowchart LR
    subgraph ESP32["ESP32-C3 Firmware (#![no_std] + Embassy)"]
        SENS["SensorSampler\n(temp, current, vib, batt, rssi)"] -->|"Stack [u8; 64]"| WIRE["tgw1-wire\n(TGW1 + CRC-16)"]
        WIRE -->|"embassy-net TcpSocket"| WIFI["esp-radio Wi-Fi STA\n(DHCPv4)"]
        WIRE -->|"StreamFramer<64>"| LED["GPIO8 Status LED\n(Toggle on ACK Ok)"]
        WIRE -->|"OtaOffer / OtaChunk"| OTA["ota.rs\n(Ed25519 + SHA-256,\nA/B slots + trial boot)"]
    end

    SIM["node-sim (Host Rust CLI)\nTCP Client + StreamFramer"] -->|"TGW1 Binary :9000"| GW["telemetry-gateway\n(Loco.rs + Tokio FrameCodec)"]
    WIFI -->|"TGW1 Binary :9000\n(41B Telemetry / 29B Heartbeat)"| GW
    GW -->|"30B Binary ACK / NACK"| WIFI
    GW -->|"30B Binary ACK / NACK"| SIM
```

---

## Workspace & Crate Overview

| Component | Target | Purpose |
| :--- | :--- | :--- |
| [`crates/tgw1-wire`](crates/tgw1-wire/src/lib.rs) | Any (`#![no_std]`, zero deps, `#![forbid(unsafe_code)]`) | Shared `TGW1` v1 encoder/decoder, compile-time **CRC-16/CCITT-FALSE** table, and zero-alloc `StreamFramer<N>` resync decoder |
| [`crates/tgw-devcfg`](crates/tgw-devcfg/src/lib.rs) | Any (`#![no_std]`, zero deps, `#![forbid(unsafe_code)]`) | Per-device config record for the `tgwcfg` partition: UID, Wi-Fi, gateway and a random command key, sealed with **CRC-32**; refuses the development key and redacts secrets in `Debug` output |
| [`crates/node-sim`](crates/node-sim/src/main.rs) | Host (`std`) | CLI TCP node simulator for stress-testing and verifying live interop against `telemetry-gateway:9000` |
| [`firmware`](firmware/src/bin/main.rs) | ESP32-C3 (`riscv32imc-unknown-none-elf`) | Async `esp-hal` + `esp-rtos` (`embassy`) + `esp-radio` Wi-Fi STA + `embassy-net` TCP client + GPIO8 ACK LED indicator |

---

## `TGW1` v1 Wire Compatibility & Design Notes

All multi-byte fields are **big-endian (network byte order)** with **CRC-16/CCITT-FALSE** (`poly = 0x1021`, `init = 0xFFFF`) computed over bytes `[2..23 + payload_len]`:

- **Telemetry (`0x01`, 41 bytes total):** 23-byte `TGW1` header + 16-byte sample (`temperature_c: f32`, `current_a: f32`, `vibration_g: f32`, `battery_mv: u16`, `rssi_dbm: i16`) + 2-byte CRC-16.
- **Heartbeat (`0x02`, 29 bytes total):** `uptime_secs: u32`.
- **ACK (`0x03`) / NACK (`0x04`, 30 bytes total):** `acked_seq: u32`, `status: u8` (`0 = Ok`, `1 = BadCrc`, `2 = UnknownDevice`, `3 = Malformed`).

### Scope & Extensibility
- **Fixed v1 Telemetry & Monitor-Only Scope:** In `v1`, `MSG_TYPE_TELEMETRY (0x01)` carries the fixed 16-byte sensor struct and the gateway responds strictly with `ACK`/`NACK` (no downlink actuation commands).
- **Forward Compatibility:** Header `msg_type` values `0x05..=0xFF` and variable `payload_len <= 1024` are supported by the framing envelope; `0x05..=0x09` now carry TLV channels, signed downlink commands and OTA frames.
- **Signed A/B OTA:** the firmware installs Ed25519-signed images relayed by `telemetry-gateway` (see [OTA updates](#4-signed-ab-ota-updates-through-telemetry-gateway)).

---

## Quickstart

### 1. Run Host Codec & Simulator Tests
```bash
cargo fmt --all -- --check
cargo clippy --workspace --all-targets -- -D warnings
cargo test --workspace
```

### 2. Test Live Against `telemetry-gateway` (No Hardware Required)
In one terminal, start [`Ellops/telemetry-gateway`](https://github.com/Ellops/telemetry-gateway) and register the default sample node (`0x32000001`):
```bash
cargo loco task fleet:simulate
cargo loco start
```
In another terminal, stream `TGW1` frames from `node-sim`:
```bash
cargo run -p node-sim -- --host 127.0.0.1 --port 9000 --uid 0x32000001 --count 5 --interval-ms 500
# Inject an over-temperature anomaly (92.5 C + FLAG_FAULT) to trigger AlertEvaluator:
cargo run -p node-sim -- --uid 0x32000001 --count 4 --anomaly
```

### 3. Build & Flash ESP32-C3 Firmware
Install the RISC-V target (`rustup target add riscv32imc-unknown-none-elf`) and [`espflash`](https://github.com/esp-rs/espflash), then build or flash with compile-time environment overrides:
```bash
cd firmware

# Optional compile-time configuration (defaults work out-of-the-box with Wokwi-GUEST):
export TGW_WIFI_SSID="YourLabWiFi"
export TGW_WIFI_PASSWORD="YourWiFiPassword"
export TGW_GATEWAY_IP="192.168.1.100"
export TGW_GATEWAY_PORT="9000"
export TGW_DEVICE_UID="0x32000001"
export TGW_SAMPLE_INTERVAL_SECS="5"
export TGW_HEARTBEAT_EVERY="6"

cargo build --release
# Flash & open serial monitor over USB-JTAG:
cargo run --release
```
*(On Windows PowerShell, set overrides with `$env:TGW_WIFI_SSID = "..."` before running `cargo build --release`.)*

### 4. Signed A/B OTA Updates (through `telemetry-gateway`)
`firmware/partitions.csv` gives the 4 MB flash two app slots (`ota_0`, `ota_1`) and a small `tgwstate` partition for the trial-boot marker; `cargo run --release` flashes with it. Two more build-time settings:
```bash
export TGW_FW_VERSION="2"            # anti-rollback version of this build (default 1)
export TGW_OTA_PUBKEY="<64-hex>"     # Ed25519 verifying key from `tgw-ota-cli keygen`; OTA stays off without it
```
Publish an update from the machine that holds the signing key:
```bash
espflash save-image --chip esp32c3 target/riscv32imc-unknown-none-elf/release/firmware fw-v2.bin
cargo run -p tgw-ota-cli -- sign --key <signing-key-hex> --version 2 --hw-rev 1 --image fw-v2.bin --out fw-v2.tgwpkg
curl -X POST http://localhost:5150/api/devices/<pid>/ota -H "Authorization: Bearer $TOKEN" \
     -H "Content-Type: application/octet-stream" --data-binary @fw-v2.tgwpkg
curl http://localhost:5150/api/devices/<pid>/ota -H "Authorization: Bearer $TOKEN"   # device-reported progress
```
The device checks the signature, hardware revision, that the version is newer than the running one, and the SHA-256 of the streamed image. It writes the inactive slot, reboots into it as a trial, and confirms the image on its first telemetry `ACK`. If the trial image can't reach the gateway within 120 s, or resets during the trial, the device boots the previous slot again.

Tested on an ESP32-C3 SuperMini: a wrong signing key, a corrupted image, a good update, a downgrade, and an image that can't reach the gateway (rolled back on its own).

### 5. Wokwi Simulation
[`firmware/wokwi.toml`](firmware/wokwi.toml) and [`firmware/diagram.json`](firmware/diagram.json) are preconfigured for **`board-esp32-c3-devkitm-1`** with an indicator LED on **`GPIO8`** and default `Wokwi-GUEST` open Wi-Fi. Build `cargo build --release` in `firmware/` and start the Wokwi simulator in VS Code (or `wokwi-cli`).

---

## License

Released under the [MIT License](LICENSE).
