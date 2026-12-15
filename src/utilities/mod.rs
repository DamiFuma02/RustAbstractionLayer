//! Reusable building blocks shared by every ECU.
//!
//! * [`svc`]: the Wireless Driver Abstraction Layer (WDAL). One [`svc::wireless::WirelessDriver`]
//!   per medium (ESP-NOW, LoRa SX127x, Wi-Fi HaLow NRC7292), a dispatcher thread per protocol
//!   and the hybrid routing logic (secure, plaintext and handshake packets on the same link).
//! * [`crypto`]: SAWL (Secure Automotive Wireless Link), a mutually authenticated
//!   4-way handshake (Ed25519 + ephemeral P-256 ECDH + HKDF-SHA256) followed by
//!   XChaCha20-Poly1305 data protection with replay window, padding and key rotation.

pub mod crypto;
pub mod svc;
