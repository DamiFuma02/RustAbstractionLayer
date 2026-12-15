//! Constants and messages shared by `ecu_1` and `ecu_2`.
//! Included from each binary with `#[path = "../common/mod.rs"] mod common;`.
#![allow(dead_code)]

use serde::{Deserialize, Serialize};

/// Locally administered MACs, programmed at boot by the ESP-NOW driver:
/// any two boards can play the two roles.
pub const ECU_1_MAC: [u8; 6] = [0x02, 0xEC, 0x00, 0x00, 0x00, 0x01];
pub const ECU_2_MAC: [u8; 6] = [0x02, 0xEC, 0x00, 0x00, 0x00, 0x02];

/// Stack size of each wireless protocol thread.
pub const THREAD_SIZE: usize = 32768;

/// SAWL secure link unless built with `--features plaintext` (both ECUs must agree).
pub const SECURE: bool = !cfg!(feature = "plaintext");

/// Made-up messages exchanged by the two ECUs.
#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
pub enum Message {
    /// ECU_1 -> ECU_2, every second.
    Telemetry { seq: u32, speed_kmh: u16, battery_mv: u16, temperature_c: i16 },
    /// ECU_2 -> ECU_1, every 3 seconds.
    Command { seq: u32, led_on: bool },
    /// ECU_1 -> ECU_2, reply to a `Command`.
    Ack { seq: u32 },
}

impl Message {
    pub fn to_bytes(&self) -> Vec<u8> {
        postcard::to_allocvec(self).unwrap_or_default()
    }

    pub fn from_bytes(bytes: &[u8]) -> Option<Self> {
        postcard::from_bytes(bytes).ok()
    }
}
