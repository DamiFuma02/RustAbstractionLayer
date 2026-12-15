# Rust Abstraction Layer

A protocol-agnostic wireless communication layer for **ESP32 ECUs** in Rust (ESP-IDF, `std`),
with an optional authenticated-encryption channel, **SAWL** (Secure Automotive Wireless Link).

The application only ever exchanges `(peer MAC, plaintext bytes)` over `mpsc` channels.
Which radio carries the bytes (**ESP-NOW**, **LoRa SX127x**, **Wi-Fi HaLow NRC7292**) and whether
a peer is **secure** or **plaintext** is pure configuration.

```
 application            ┌───────────── dispatcher thread (one per protocol) ─────────────┐
 ───────────            │                                                                 │
 (mac, plaintext) ──tx──►  SecureManager per secure peer ── seal / handshake ──┐          │
                        │  (no manager = plaintext peer) ──────────────────────┤          │
 (proto, mac, pt) ◄─rx──┤  process_incoming ◄─ PacketType {Secure|Insecure|HS} ┤ framing ─┼─► WirelessDriver
                        └─────────────────────────────────────────────────────────────────┘   (ESP-NOW / LoRa / HaLow)
```

## Layout

| Path | What |
| :--- | :--- |
| `src/utilities/svc/` | **WDAL**: `WirelessDriver` trait + ESP-NOW / LoRa / HaLow drivers, per-protocol framing, `protocol_thread_loop` dispatcher. Details in [`src/utilities/svc/README.md`](src/utilities/svc/README.md). |
| `src/utilities/crypto/` | **SAWL**: identity (Ed25519 in NVS), 4-way handshake (P-256 ECDH + HKDF-SHA256, transcript-bound), XChaCha20-Poly1305 sessions with replay window, padding and key rotation. Technical report in [`src/utilities/crypto/README.md`](src/utilities/crypto/README.md), Tamarin / ProVerif models next to it. |
| `src/bin/ecu_1/` | Peer modelled on the **telemetry** main: sends `Telemetry` every second, answers each `Command` with an `Ack`. |
| `src/bin/ecu_2/` | Peer modelled on the **bridge** main: logs telemetry, sends a `Command` every 3 s, tracks the connection status of every (protocol, peer). |
| `src/bin/common/` | MACs, constants and the `Message` enum shared by the two ECUs. |
| `examples/ecu_1.rs`, `examples/ecu_2.rs` | Minimal ESP-NOW-only ping/pong pair. |
| `examples/provision_identity.rs`, `examples/provision_peer.rs` | Key provisioning for the secure link. |

## Requirements

* Rust ESP toolchain: [`espup`](https://github.com/esp-rs/espup) (`espup install`, then `. ~/export-esp.sh`)
* `cargo install ldproxy espflash`
* Two ESP32 boards. Default target is **ESP32-S3**; change `target` + `MCU` in `.cargo/config.toml` for other chips
  (the bins' LoRa/HaLow pin choices are for the S3 boards).

All dependencies come from crates.io. ESP-IDF v5.4 is fetched automatically on the first build.

## Quick start

### Plaintext link

```sh
cargo run --release --bin ecu_1 --features plaintext   # board A
cargo run --release --bin ecu_2 --features plaintext   # board B
```

### Secure link (SAWL, the default)

Each board needs its own identity and the peer's public key (the trust anchor). NVS survives re-flashing.

```sh
# 1. on each board: create the identity and print the public key
cargo run --release --example provision_identity

# 2. cross-provision the peers (PEER_MAC = the MAC the peer uses on the link)
PEER_MAC=02:ec:00:00:00:02 PEER_PUBKEY=<board B PUBLIC_KEY> cargo run --release --example provision_peer  # board A
PEER_MAC=02:ec:00:00:00:01 PEER_PUBKEY=<board A PUBLIC_KEY> cargo run --release --example provision_peer  # board B

# 3. run the peers
cargo run --release --bin ecu_1   # board A
cargo run --release --bin ecu_2   # board B
```

The minimal pair works the same way: `cargo run --release --example ecu_1` / `--example ecu_2`.

The demo MACs (`02:ec:00:00:00:01/02`) are locally administered addresses that the ESP-NOW driver
programs at boot, so any two boards can play either role. The SAWL identity is bound to the factory
eFuse MAC (chip ID), not to these values.

### Cargo features

| Feature | Effect (demo bins/examples) |
| :--- | :--- |
| *(none)* | ESP-NOW only, SAWL secure |
| `plaintext` | Peers are configured as insecure. **Both boards must agree.** |
| `lora` | Adds a LoRa link (SX127x on the shared SPI bus) |
| `halow` | Adds a Wi-Fi HaLow link (NRC7292 on the shared SPI bus) |

With `lora`/`halow`, ECU_1 sends its telemetry on every configured link.

## Messages

The ECUs exchange a made-up `Message` enum (in `src/bin/common/mod.rs`), serialized with postcard:

| Message | Direction | Content |
| :--- | :--- | :--- |
| `Telemetry` | ECU_1 → ECU_2, every 1 s | `seq`, `speed_kmh`, `battery_mv`, `temperature_c` |
| `Command` | ECU_2 → ECU_1, every 3 s | `seq`, `led_on` |
| `Ack` | ECU_1 → ECU_2 | `seq` of the command |

## Using the library

```rust
let mut map: HashMap<u8, (Vec<[u8; 6]>, Vec<bool>)> = HashMap::new();
map.insert(WirelessProtocol::EspNow as u8, (vec![PEER], vec![true])); // true = SAWL

let config = ProtocolConfig { protocol: WirelessProtocol::EspNow, curr_mac: ME, peer_macs: vec![PEER],
    security_flags: vec![true], max_buffer_capacity: get_max_buffer_size(map),
    modem: Some(peripherals.modem), nvs: Some(nvs.clone()), irq: None, reset: None,
    frequency: None, shared_spi_bus: None, cs: None };

std::thread::Builder::new().stack_size(32 * 1024)
    .spawn(move || protocol_thread_loop(config, id_manager, from_main, to_main))?;

to_radio.send((PEER, b"hello".to_vec()))?;            // encrypted transparently
let (protocol, src, plaintext) = from_radio.recv()?;   // decrypted, authenticated
```

See `examples/ecu_1.rs` for the minimal wiring and `src/bin/ecu_1/main.rs` for the multi-protocol version.

## Security notes

* **Fail closed.** A peer flagged as secure is never downgraded to plaintext: if its key is missing, malformed or
  small-order, its dispatcher thread logs the reason and stops.
* **Provision a key per peer.** Keys live in NVS under `pk_<peer mac hex>`; nothing is hard-coded in the library.
* **Production hardening** (not enabled in this demo config): enable **NVS encryption**, **flash encryption** and
  **Secure Boot v2** so the long-term Ed25519 key can't be read or replaced from flash.
* Untrusted frames are length-checked before parsing on all three media; LoRa frames not addressed to this node are dropped.

