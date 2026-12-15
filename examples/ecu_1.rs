//! ECU_1: sends a `Ping` every second and logs the `Pong` replies.
//! Minimal ESP-NOW-only version of the `ecu_1` / `ecu_2` binaries.
//!
//! ```text
//! cargo run --release --example ecu_1                       # secure link
//! cargo run --release --example ecu_1 --features plaintext  # plaintext link
//! ```

use std::collections::HashMap;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use esp_idf_hal::prelude::*;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use rust_abstraction_layer::utilities::crypto::channel::get_max_buffer_size;
use rust_abstraction_layer::utilities::crypto::identity::*;
use rust_abstraction_layer::utilities::svc::dispatcher::{protocol_thread_loop, ProtocolConfig};
use rust_abstraction_layer::utilities::svc::wireless::WirelessProtocol;
use serde::{Deserialize, Serialize};

const LOCAL_MAC: [u8; 6] = [0x02, 0xEC, 0x00, 0x00, 0x00, 0x01];
const PEER_MAC: [u8; 6] = [0x02, 0xEC, 0x00, 0x00, 0x00, 0x02];
const SECURE: bool = !cfg!(feature = "plaintext");

#[derive(Serialize, Deserialize, Debug)]
enum Message {
    Ping { seq: u32 },
    Pong { seq: u32 },
}

fn main() {
    let _ = esp_idf_sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();
    log::info!("ecu_1 starting ({})", if SECURE { "secure" } else { "plaintext" });

    let peripherals = Peripherals::take().expect("Failed to take peripherals");
    let nvs_partition = EspDefaultNvsPartition::take().expect("Failed to take NVS partition");

    // Wireless configuration: ESP-NOW only
    let mut protocol_map: HashMap<u8, (Vec<[u8; 6]>, Vec<bool>)> = HashMap::new();
    protocol_map.insert(WirelessProtocol::EspNow as u8, (vec![PEER_MAC], vec![SECURE]));

    let (main_tx, main_rx) = std::sync::mpsc::sync_channel::<(WirelessProtocol, [u8; 6], Vec<u8>)>(64);
    let (tx_in, rx_in) = std::sync::mpsc::sync_channel::<([u8; 6], Vec<u8>)>(64);

    let mut id_manager_opt = None;
    if SECURE {
        let mut id_manager = IdentityManager::new(nvs_partition.clone()).expect("IdentityManager required");
        id_manager.print_provisioning_info().expect("Provisioning info required");
        id_manager_opt = Some(id_manager);
    }
    let id_manager_shared = std::sync::Arc::new(Mutex::new(id_manager_opt));

    let config = ProtocolConfig {
        protocol: WirelessProtocol::EspNow,
        curr_mac: LOCAL_MAC,
        peer_macs: vec![PEER_MAC],
        security_flags: vec![SECURE],
        modem: Some(peripherals.modem),
        nvs: Some(nvs_partition),
        irq: None,
        reset: None,
        frequency: None,
        shared_spi_bus: None,
        cs: None,
        max_buffer_capacity: get_max_buffer_size(protocol_map),
    };
    std::thread::Builder::new()
        .name("EspNow".into())
        .stack_size(32768)
        .spawn(move || protocol_thread_loop(config, id_manager_shared, rx_in, main_tx))
        .expect("Failed to spawn protocol thread");

    let mut seq: u32 = 0;
    let mut last_ping = Instant::now();
    loop {
        if let Ok((_protocol, src_mac, received_bytes)) = main_rx.try_recv() {
            match postcard::from_bytes::<Message>(&received_bytes) {
                Ok(message) => log::info!("Received {:?} from {}", message, hex::encode(src_mac)),
                Err(_) => log::warn!("Undecodable message from {}", hex::encode(src_mac)),
            }
        }

        if last_ping.elapsed() >= Duration::from_secs(1) {
            last_ping = Instant::now();
            seq = seq.wrapping_add(1);
            let message = Message::Ping { seq };
            let _ = tx_in.send((PEER_MAC, postcard::to_allocvec(&message).unwrap_or_default()));
            log::info!("Sent {:?}", message);
        }

        thread::sleep(Duration::from_millis(10));
    }
}
