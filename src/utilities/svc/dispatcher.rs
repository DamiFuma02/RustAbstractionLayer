use std::{collections::HashMap, sync::{Arc, Mutex}, time::Duration};

use esp_idf_hal::spi::SpiDriver;
use esp_idf_hal::modem;
use esp_idf_svc::hal::gpio::*;
use crate::utilities::{crypto::{channel::SecureManager, crypto::{MAC_SIZE}, identity::IdentityManager}, svc::wireless::{WirelessDriver, WirelessProtocol, get_wireless_driver, receive_wireless_data, send_wireless_data}};
use esp_idf_svc::nvs::EspDefaultNvsPartition;

pub struct ProtocolConfig{
    pub protocol: WirelessProtocol,
    pub curr_mac: [u8; MAC_SIZE],
    pub peer_macs: Vec<[u8; MAC_SIZE]>, // Support multiple peers
    pub security_flags: Vec<bool>,
    pub max_buffer_capacity: usize,
    // ESP-NOW specific
    pub modem: Option<modem::Modem>,
    pub nvs: Option<EspDefaultNvsPartition> ,
    // HALOW specific
    pub irq: Option<AnyIOPin>,
    // LoRa specific
    pub reset: Option<AnyIOPin>,
    pub frequency: Option<i64>, 
    // HaLOW LORA common
    pub shared_spi_bus: Option<std::sync::Arc<SpiDriver<'static>>>,
    pub cs: Option<AnyIOPin>,
}



pub fn protocol_thread_loop(
    config: ProtocolConfig,
    id_manager_arc: Arc<Mutex<Option<IdentityManager>>>,
    rx_from_main: std::sync::mpsc::Receiver<([u8; MAC_SIZE], Vec<u8>)>,
    tx_to_main: std::sync::mpsc::SyncSender<(WirelessProtocol,[u8; MAC_SIZE], Vec<u8>)>,
) {
    let max_buffer_capacity = config.max_buffer_capacity;
    let protocol = config.protocol;
    let curr_mac = config.curr_mac;
    let peers_macs = config.peer_macs.clone();
    let security_flags = config.security_flags.clone();
    let mut wireless_driver:Box<dyn WirelessDriver>  = get_wireless_driver(config);
    let mut peers_secure_managers: HashMap<[u8; 6], SecureManager> = HashMap::new();


    
    if peers_macs.len() != security_flags.len() {
        log::error!("[{:?}] peer_macs / security_flags length mismatch: protocol thread stopping", protocol);
        return;
    }

    for (peer_mac, &secure) in peers_macs.iter().zip(security_flags.iter()) {
        if !secure {
            continue;
        }
        match build_secure_manager(protocol, curr_mac, *peer_mac, &id_manager_arc, max_buffer_capacity) {
            Ok(manager) => {
                peers_secure_managers.insert(*peer_mac, manager);
            }
            Err(e) => {
                // Fail closed: a peer flagged as secure is never silently downgraded to
                // plaintext (a MAC missing from the map would be treated as insecure).
                log::error!(
                    "[{:?}] cannot set up the secure link with {}: {}. Protocol thread stopping.",
                    protocol, hex::encode(peer_mac), e
                );
                return;
            }
        }
    }


    loop {
        // Check for outgoing (target,plaintext) data from Main
        if let Ok((target,plaintext)) = rx_from_main.try_recv() {
            send_wireless_data(&mut wireless_driver, &mut peers_secure_managers,curr_mac, target, &plaintext);
        }

        // 2. Check for incoming data from Hardware
        if let Some((src, plaintext)) = receive_wireless_data(&mut wireless_driver, &mut peers_secure_managers,curr_mac,&peers_macs) {
            let _ = tx_to_main.send((protocol,src, plaintext));  // maybe add also the current protocol_id
        }

        std::thread::sleep(Duration::from_millis(1));
    }
}


/// Builds the `SecureManager` (SAWL channel) for one peer.
///
/// AD context = `[ProtocolID | MAC_low | MAC_high]`: MACs are sorted so both peers derive
/// the same bytes regardless of who is the initiator.
fn build_secure_manager(
    protocol: WirelessProtocol,
    curr_mac: [u8; MAC_SIZE],
    peer_mac: [u8; MAC_SIZE],
    id_manager_arc: &Arc<Mutex<Option<IdentityManager>>>,
    max_buffer_capacity: usize,
) -> Result<SecureManager, String> {
    let mut macs = [curr_mac, peer_mac];
    macs.sort();
    let mut ad = Vec::with_capacity(1 + 2 * MAC_SIZE);
    ad.push(protocol as u8);
    ad.extend_from_slice(&macs[0]);
    ad.extend_from_slice(&macs[1]);

    let mut guard = id_manager_arc
        .lock()
        .map_err(|_| "IdentityManager mutex poisoned".to_string())?;
    let id_manager = guard
        .as_mut()
        .ok_or_else(|| "a peer requires a secure link but no IdentityManager was provided".to_string())?;
    let local_signing_key = id_manager.get_my_private()?;
    let peer_verifying_key = id_manager.get_peer_public(peer_mac)?;
    let local_chip_id = id_manager.get_chip_id()?;
    Ok(SecureManager::new(
        peer_mac,
        ad,
        local_signing_key,
        peer_verifying_key,
        local_chip_id,
        max_buffer_capacity,
    ))
}
