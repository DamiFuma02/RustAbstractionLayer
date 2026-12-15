//! # Rust Abstraction Layer
//!
//! Protocol-agnostic wireless communication for ESP32 ECUs (ESP-IDF, `std`).
//! The reusable code lives in [`utilities`] (`svc` + `crypto`); the ECU programs are in `src/bin/`.
//!
//! The application talks to the dispatcher threads only through `mpsc` channels carrying
//! `(peer MAC, plaintext bytes)`: whether a peer is secure or plaintext is configuration.

pub mod utilities;
