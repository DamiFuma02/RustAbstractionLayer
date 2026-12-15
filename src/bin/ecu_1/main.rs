//! ECU_1 (telemetry side): sends `Telemetry` to ECU_2 every second
//! and answers every `Command` with an `Ack`.

#[path = "../common/mod.rs"]
mod common;

use std::collections::HashMap;
use std::sync::Mutex;
use std::thread;
use std::time::{Duration, Instant};

use common::{Message, ECU_1_MAC, ECU_2_MAC, SECURE, THREAD_SIZE};
use esp_idf_hal::prelude::*;
use esp_idf_hal::spi::config::DriverConfig;
use esp_idf_svc::nvs::EspDefaultNvsPartition;
use rust_abstraction_layer::utilities::crypto::channel::get_max_buffer_size;
use rust_abstraction_layer::utilities::crypto::identity::*;
use rust_abstraction_layer::utilities::svc::dispatcher::{protocol_thread_loop, ProtocolConfig};
use rust_abstraction_layer::utilities::svc::wireless::{get_protocol_from_id, WirelessProtocol};

fn main() {
    let _ = esp_idf_sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();
    log::info!("ECU_1 starting ({})", if SECURE { "secure" } else { "plaintext" });

    // Taking peripherals
    let peripherals = Peripherals::take().expect("Failed to take peripherals");

    // ------------------------------- //
    //      Shared SPI3 Bus Setup      //
    // ------------------------------- //
    let spi_bus_3 = std::sync::Arc::new(
        esp_idf_hal::spi::SpiDriver::new(
            peripherals.spi3,
            peripherals.pins.gpio5,       // SCK (Shared)
            peripherals.pins.gpio6,       // MOSI (Shared)
            Some(peripherals.pins.gpio7), // MISO (Shared)
            &DriverConfig::default(),
        )
        .expect("Failed to initialise SPI3"),
    );

    // ------------------------------- //
    //  Wireless Communication Config  //
    // ------------------------------- //
    let mut protocol_map: HashMap<u8, (Vec<[u8; 6]>, Vec<bool>)> = HashMap::new();
    protocol_map.insert(WirelessProtocol::EspNow as u8, (vec![ECU_2_MAC], vec![SECURE]));
    #[cfg(feature = "lora")]
    protocol_map.insert(WirelessProtocol::Lora as u8, (vec![ECU_2_MAC], vec![SECURE]));
    #[cfg(feature = "halow")]
    protocol_map.insert(WirelessProtocol::Halow as u8, (vec![ECU_2_MAC], vec![SECURE]));

    let (main_tx, main_rx) = std::sync::mpsc::sync_channel::<(WirelessProtocol, [u8; 6], Vec<u8>)>(1024); // (protocol, mac_addr, plaintext)

    let modem = peripherals.modem;
    let nvs_partition = EspDefaultNvsPartition::take().expect("Failed to take NVS partition");

    let mut identity_manager_required: bool = false;
    for (_protocol, peers_config) in &protocol_map {
        // check if at least one peer requires secure transmission
        if peers_config.1.contains(&true) {
            identity_manager_required = true;
            break;
        }
    }
    let mut id_manager_opt = None;
    if identity_manager_required {
        let mut id_manager = IdentityManager::new(nvs_partition.clone()).expect("IdentityManager required");
        id_manager.print_provisioning_info().expect("provisioning info required");
        id_manager_opt = Some(id_manager);
    }
    let id_manager_shared: std::sync::Arc<Mutex<Option<IdentityManager>>> = std::sync::Arc::new(Mutex::new(id_manager_opt));

    // one sender per protocol: the user chooses the protocol on which to send the data
    let mut protocol_senders: HashMap<u8, std::sync::mpsc::SyncSender<([u8; 6], Vec<u8>)>> = HashMap::new();
    let mut modem_value = Some(modem);
    let mut wireless_reset_value = Some(peripherals.pins.gpio12.into());
    let mut halow_cs_value = Some(peripherals.pins.gpio11.into());
    let mut lora_cs_value = Some(peripherals.pins.gpio18.into());
    let mut irq_value = Some(peripherals.pins.gpio17.into());

    let max_buffer_capacity = get_max_buffer_size(protocol_map.clone());

    for (protocol_id, peers_config) in protocol_map {
        let protocol = get_protocol_from_id(protocol_id);
        let peer_macs = peers_config.0;
        let security_flags = peers_config.1;
        assert!(peer_macs.len() == security_flags.len(), "Length mismatch");
        if peer_macs.is_empty() {
            continue;
        }
        let (tx_in, rx_in) = std::sync::mpsc::sync_channel::<([u8; 6], Vec<u8>)>(1024); // (mac_addr, plaintext)
        protocol_senders.insert(protocol_id, tx_in);
        let config: ProtocolConfig = match protocol {
            WirelessProtocol::EspNow => ProtocolConfig {
                protocol,
                curr_mac: ECU_1_MAC,
                peer_macs,
                security_flags,
                modem: modem_value.take(),
                nvs: Some(nvs_partition.clone()),
                irq: None,
                reset: None,
                frequency: None,
                shared_spi_bus: None,
                cs: None,
                max_buffer_capacity,
            },
            WirelessProtocol::Lora => ProtocolConfig {
                protocol,
                curr_mac: ECU_1_MAC,
                peer_macs,
                security_flags,
                modem: None,
                nvs: None,
                irq: None,
                reset: wireless_reset_value.take(),
                frequency: None, // default frequency
                shared_spi_bus: Some(spi_bus_3.clone()),
                cs: lora_cs_value.take(),
                max_buffer_capacity,
            },
            WirelessProtocol::Halow => ProtocolConfig {
                protocol,
                curr_mac: ECU_1_MAC,
                peer_macs,
                security_flags,
                modem: None,
                nvs: None,
                irq: irq_value.take(),
                reset: None,
                frequency: None,
                shared_spi_bus: Some(spi_bus_3.clone()),
                cs: halow_cs_value.take(),
                max_buffer_capacity,
            },
        };
        let thread_id_manager = id_manager_shared.clone();
        let thread_main_tx = main_tx.clone();
        std::thread::Builder::new()
            .name(format!("{:?}", protocol_id))
            .stack_size(THREAD_SIZE)
            .spawn(move || {
                protocol_thread_loop(config, thread_id_manager, rx_in, thread_main_tx);
            })
            .expect("Failed to spawn protocol thread");
    }

    // ------------------------------- //
    //            Main loop            //
    // ------------------------------- //
    let mut seq: u32 = 0;
    let mut last_telemetry = Instant::now();

    loop {
        // Receive messages from wireless
        if let Ok((protocol, src_mac, received_bytes)) = main_rx.try_recv() {
            match Message::from_bytes(&received_bytes) {
                Some(Message::Command { seq, led_on }) => {
                    log::info!("[{:?}] Command #{} from {}: led_on = {}", protocol, seq, hex::encode(src_mac), led_on);
                    // reply on the same protocol
                    if let Some(sender) = protocol_senders.get(&(protocol as u8)) {
                        let _ = sender.send((src_mac, Message::Ack { seq }.to_bytes()));
                    }
                }
                Some(other) => log::info!("[{:?}] Received {:?}", protocol, other),
                None => log::warn!("[{:?}] Undecodable message from {}", protocol, hex::encode(src_mac)),
            }
        }

        // Send telemetry to ECU_2 every second, on every configured protocol
        if last_telemetry.elapsed() >= Duration::from_secs(1) {
            last_telemetry = Instant::now();
            seq = seq.wrapping_add(1);
            let message = Message::Telemetry {
                seq,
                speed_kmh: (seq % 120) as u16,
                battery_mv: 12_600 - (seq % 600) as u16,
                temperature_c: 25 + (seq % 10) as i16,
            };
            for sender in protocol_senders.values() {
                let _ = sender.send((ECU_2_MAC, message.to_bytes()));
            }
            log::info!("Sent {:?}", message);
        }

        thread::sleep(Duration::from_millis(10));
    }
}
