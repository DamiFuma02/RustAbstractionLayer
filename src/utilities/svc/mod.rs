//! Wireless Driver Abstraction Layer (WDAL).
//!
//! One `WirelessDriver` per physical medium (ESP-NOW, LoRa, Wi-Fi HaLow), a per-protocol
//! dispatcher thread, and the hybrid secure/plaintext routing logic. See `README.md`.

pub mod espnow;
pub mod wifi;
pub mod wireless;
pub mod lora;
pub mod halow;
pub mod dispatcher;