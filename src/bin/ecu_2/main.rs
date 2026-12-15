//! ECU_2 (bridge side): logs the `Telemetry` received from ECU_1, sends a `Command`
//! every 3 seconds and tracks the connection status of every (protocol, peer).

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
    log::info!("ECU_2 starting ({})", if SECURE { "secure" } else { "plaintext" });

    // Taking peripherals
    let peripherals = Peripherals::take().expect("Failed to take peripherals");

    // ------------------------------- //
    //  Wireless Driver configuration  //
    // ------------------------------- //
    let nvs_partition = EspDefaultNvsPartition::take().expect("Failed to take NVS partition");

    let spi_bus_3 = std::sync::Arc::new(
        esp_idf_hal::spi::SpiDriver::new(
            peripherals.spi2,
            peripherals.pins.gpio9,        // SCK (Shared)
            peripherals.pins.gpio10,       // MOSI (Shared)
            Some(peripherals.pins.gpio14), // MISO (Shared)
            &DriverConfig::default(),
        )
        .expect("Failed to initialise SPI2"),
    );
    let modem = peripherals.modem;

    // ------------------------------- //
    //  Wireless Communication Config  //
    // ------------------------------- //
    let mut protocol_map: HashMap<u8, (Vec<[u8; 6]>, Vec<bool>)> = HashMap::new();
    protocol_map.insert(WirelessProtocol::EspNow as u8, (vec![ECU_1_MAC], vec![SECURE]));
    #[cfg(feature = "lora")]
    protocol_map.insert(WirelessProtocol::Lora as u8, (vec![ECU_1_MAC], vec![SECURE]));
    #[cfg(feature = "halow")]
    protocol_map.insert(WirelessProtocol::Halow as u8, (vec![ECU_1_MAC], vec![SECURE]));

    let mut protocol_peers_connection_status: HashMap<(u8, [u8; 6]), (Option<Instant>, bool)> = HashMap::new();
    let (main_tx, main_rx) = std::sync::mpsc::sync_channel::<(WirelessProtocol, [u8; 6], Vec<u8>)>(1024); // (protocol, mac_addr, plaintext)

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
        id_manager.print_provisioning_info().expect("Provisioning info required");
        id_manager_opt = Some(id_manager);
    }
    let id_manager_shared: std::sync::Arc<Mutex<Option<IdentityManager>>> = std::sync::Arc::new(Mutex::new(id_manager_opt));

    // one sender per protocol: the user chooses the protocol on which to send the data
    let mut protocol_senders: HashMap<u8, std::sync::mpsc::SyncSender<([u8; 6], Vec<u8>)>> = HashMap::new();
    let mut modem_value = Some(modem);
    let mut wireless_reset_value = Some(peripherals.pins.gpio13.into());
    let mut halow_cs_value = Some(peripherals.pins.gpio15.into());
    let mut lora_cs_value = Some(peripherals.pins.gpio4.into());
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
        for peer in peer_macs.clone() {
            protocol_peers_connection_status.insert((protocol_id, peer), (None, false));
        }
        let (tx_in, rx_in) = std::sync::mpsc::sync_channel::<([u8; 6], Vec<u8>)>(1024); // (mac_addr, plaintext)
        protocol_senders.insert(protocol_id, tx_in);
        let config: ProtocolConfig = match protocol {
            WirelessProtocol::EspNow => ProtocolConfig {
                protocol,
                curr_mac: ECU_2_MAC,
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
                curr_mac: ECU_2_MAC,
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
                curr_mac: ECU_2_MAC,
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
    let receive_time = Duration::from_secs(10);
    let mut last_display_state: Option<(usize, usize)> = None;
    let mut command_seq: u32 = 0;
    let mut last_command = Instant::now();

    loop {
        // Receive messages from wireless
        if let Ok((protocol, src_mac, received_bytes)) = main_rx.try_recv() {
            if let Some((instant, flag)) = protocol_peers_connection_status.get_mut(&(protocol as u8, src_mac)) {
                *instant = Some(Instant::now());
                *flag = true;
            }
            match Message::from_bytes(&received_bytes) {
                Some(Message::Telemetry { seq, speed_kmh, battery_mv, temperature_c }) => log::info!(
                    "[{:?}] Telemetry #{} from {}: {} km/h, {} mV, {} C",
                    protocol, seq, hex::encode(src_mac), speed_kmh, battery_mv, temperature_c
                ),
                Some(Message::Ack { seq }) => log::info!("[{:?}] Ack for command #{}", protocol, seq),
                Some(other) => log::info!("[{:?}] Received {:?}", protocol, other),
                None => log::warn!("[{:?}] Undecodable message from {}", protocol, hex::encode(src_mac)),
            }
        }

        // check if connection established for all (protocol, peer) couples
        for (_key, (instant, flag)) in &mut protocol_peers_connection_status {
            if let Some(t) = *instant {
                if Instant::now().duration_since(t) > receive_time {
                    *instant = None;
                    *flag = false;
                }
            }
        }
        let mut conn_count = 0;
        let mut disconn_count = 0;
        for (_key, (_instant, is_connected)) in &protocol_peers_connection_status {
            if *is_connected {
                conn_count += 1;
            } else {
                disconn_count += 1;
            }
        }
        if last_display_state != Some((conn_count, disconn_count)) {
            log::info!("Connected: {}, Disconnected: {}", conn_count, disconn_count);
            last_display_state = Some((conn_count, disconn_count));
        }

        // Send a command to ECU_1 every 3 seconds over ESP-NOW
        if last_command.elapsed() >= Duration::from_secs(3) {
            last_command = Instant::now();
            command_seq = command_seq.wrapping_add(1);
            let message = Message::Command { seq: command_seq, led_on: command_seq % 2 == 0 };
            let protocol_id: u8 = WirelessProtocol::EspNow as u8;
            if let Some(sender) = protocol_senders.get(&protocol_id) {
                let _ = sender.send((ECU_1_MAC, message.to_bytes()));
            }
            log::info!("Sent {:?}", message);
        }

        thread::sleep(Duration::from_millis(10));
    }
}
