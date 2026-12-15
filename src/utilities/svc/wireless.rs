use esp_idf_hal::spi::*;
use esp_idf_hal::gpio::*;
use esp_idf_hal::prelude::*;
use crate::utilities::crypto::channel::ProcessResult;
use crate::utilities::crypto::channel::{SecureManager};
use crate::utilities::crypto::crypto::Role;
use crate::utilities::crypto::crypto::get_role_id;
use crate::utilities::crypto::crypto::{CustomErrorCode};
use crate::utilities::crypto::crypto::MAC_SIZE;
use crate::utilities::svc::dispatcher::ProtocolConfig;

use crate::utilities::svc::halow::HALOW_WIFI_MAC_HEADER_SIZE;
// Assuming these are your internal modules
use crate::utilities::svc::{
    lora::LoraDriver,
    halow::HalowDriver,
    wifi::{Wifi, EspNowAdapter}
};
#[derive(Debug, Clone, Copy)]
pub enum WirelessProtocol {
    EspNow = 0,
    Lora = 1,
    Halow = 2,
}

pub fn get_protocol_from_id(protocol_id: u8) -> WirelessProtocol {
    if protocol_id == WirelessProtocol::Lora as u8 {
        return WirelessProtocol::Lora
    } else if protocol_id == WirelessProtocol::Halow as u8 {
        return WirelessProtocol::Halow
    } else {  // fallback to espnow
        return WirelessProtocol::EspNow            
    };
}

pub struct OutgoingMessage {
    pub target_mac: [u8; MAC_SIZE],
    pub data: Vec<u8>,
}

pub struct IncomingMessage {
    pub protocol: WirelessProtocol,
    pub src_mac: [u8; MAC_SIZE],
    pub data: Vec<u8>,
}

pub const PACKET_TYPE_SIZE: usize = 1;
pub enum PacketType {
    Secure = 0,
    Insecure = 1,
    Handshake = 2
}

pub fn get_packet_type_from_id(protocol_id: u8) -> PacketType {
    if protocol_id == PacketType::Secure as u8 {
        return PacketType::Secure
    } else if protocol_id == PacketType::Handshake as u8 {
        return PacketType::Handshake
    } else {  // fallback to espnow
        return PacketType::Insecure         
    };
}

pub const MAC_HEADER_SIZE: usize = 24; 
pub const ESPNOW_MTU: usize = 250;  //bytes
pub const ESPNOW_BITRATE: usize = 4*1000000;  // 4Mbps
pub const LORA_MTU: usize = 255;  //bytes for LoRaWAN/LoRa
pub const LORA_BITRATE: usize = 50*1000;  // 50kbps
pub const HALOW_MTU: usize = 1500;  //bytes
pub const HALOW_BITRATE: usize = 16*1000000;  // 16Mbps
pub const LORAHALOW_SOFTWARE_HEADER_SIZE :usize = PACKET_TYPE_SIZE+2*MAC_SIZE;  // PacketType(1) + DST_MAC+ SRC_MAC 
pub const MTUS: &[usize] = &[ESPNOW_MTU, LORA_MTU, HALOW_MTU];
pub const BROADCAST_MAC: [u8;MAC_SIZE] = [0xFF; MAC_SIZE];

pub fn get_protocol_mtu(protocol: WirelessProtocol) -> usize{
    match protocol {
        WirelessProtocol::EspNow => ESPNOW_MTU,
        WirelessProtocol::Lora => LORA_MTU,
        WirelessProtocol::Halow => HALOW_MTU,
    }
}

pub const MIN_MTU: usize = {
    let mut min = MTUS[0];
    let mut i = 1;
    while i < MTUS.len() {
        if MTUS[i] < min {
            min = MTUS[i];
        }
        i += 1;
    }
    min
};

/// Trait to abstract different wireless physical layers
pub trait WirelessDriver {
    /// Send raw bytes (also for cryptography) to a specific destination (MAC or Address)
    fn send_raw_bytes(&mut self, addr: [u8; MAC_SIZE], data: &[u8]) -> Result<(), String>;
    /// The maximum payload size supported by this transport
    fn max_payload_len(&self) -> usize;
    /// Attempts to receive a packet. Returns (Source MAC/ID, Data).
    fn receive(&mut self) -> Option<([u8; MAC_SIZE], Vec<u8>)>;
    /// 
    fn get_current_protocol(&self) -> WirelessProtocol;
}

pub fn send_wireless_data(
    driver: &mut Box<dyn WirelessDriver>,
    peers_secure_managers: &mut std::collections::HashMap<[u8; MAC_SIZE], SecureManager>,
    src_mac: [u8;MAC_SIZE],
    target_mac: [u8; MAC_SIZE],
    data: &[u8],    // plaintext to send (secure or insecure mode)
) {
    let curr_role = Role::Initiator;
    let idx = get_role_id(&curr_role);
    match peers_secure_managers.get_mut(&target_mac) {
        Some(mgr) => {
            // --- SECURE MODE ---
            match mgr.seal(data) {
                Ok(Some(encrypted_packet)) => {
                    // Session is established: Send the AEAD encrypted packet
                    handle_send_data(src_mac,target_mac,&encrypted_packet,driver,PacketType::Secure as u8);
                }
                Ok(None) => {
                    // Handshake is currently in progress: 
                    // The manager has already added this data to its internal 'pending_buffer'.
                    log::debug!("Data buffered in SecureManager for {:?}", target_mac);
                }
                Err(err_data) => {
                    match err_data.error_code{
                        CustomErrorCode::SessionUninitialized => {
                            // Session is uninitialized or has timed out or has key expired:
                            log::info!("{}. Initiating handshake with {:?} ...",err_data.err_msg, hex::encode(target_mac.clone()));
                            if let Ok(hs) = mgr.create_authenticated_handshake() {
                                // now mgr is in SentStep1 state for the sender size
                                // NOTE: do not change with send_wireless_data() because the session isn't established yet
                                // otherwise the handshake packet will be buffered instead of sent
                                log::info!("Curr state {}",mgr.states[idx].to_string());
                                handle_send_data(src_mac,target_mac,&hs,driver,PacketType::Handshake as u8);
                                log::info!("Handshake sent");
                                log::info!("Curr state {}",mgr.states[idx].to_string());
                            }        
                        },
                        CustomErrorCode::ResponderUnavailable => {
                            panic!("{}",&err_data.err_msg);
                        }
                        _ => {
                            log::error!("{}",err_data.err_msg);
                        }
                    }
                    
                }
            }
        }
        None => {
            // --- UNSECURED MODE ---
            handle_send_data(src_mac,target_mac,data,driver,PacketType::Insecure as u8);
        }
    }
}

fn handle_send_data(src_mac: [u8;MAC_SIZE],target_mac: [u8; MAC_SIZE],data: &[u8],driver: &mut Box<dyn WirelessDriver> ,packet_type_id: u8){
    let protocol = driver.get_current_protocol();
    let packet_type = get_packet_type_from_id(packet_type_id);
    let mut payload: Vec<u8> = Vec::new();
    // set packet_type_id for all protocols, 
    // since they all need to be able to distinguish Secure,Insecure or Handshake 
    payload.push(packet_type_id);
    log::info!("handle_send_data called");
    match protocol {
        WirelessProtocol::EspNow => {
            // espnow handles routing so there's no need to additional software headers
        }
        WirelessProtocol::Lora => {
            payload.extend_from_slice(&target_mac);
            payload.extend_from_slice(&src_mac); 
        },
        WirelessProtocol::Halow => {
            match packet_type{
                _ => { 
                    // setting only the packet type 
                    // since the mac addresses are in clear
                }
            }
        },
    }
    payload.extend_from_slice(data);
    let _ = driver.send_raw_bytes(target_mac, &payload);
}



/// Receives and processes wireless data, handling security handshakes and decryption.
/// Returns Some((src_mac, plaintext)) if application data is ready, otherwise None.
pub fn receive_wireless_data(
    driver: &mut Box<dyn WirelessDriver>,
    peer_managers: &mut std::collections::HashMap<[u8; MAC_SIZE], SecureManager>,
    curr_mac: [u8;MAC_SIZE],
    peer_macs: &[[u8;MAC_SIZE]]
) -> Option<([u8; MAC_SIZE], Vec<u8>)> {
    let protocol = driver.get_current_protocol();
    let (phys_addr, raw_bytes) = driver.receive()?;
    match protocol {
        WirelessProtocol::EspNow => {
            // Drop empty frames instead of panicking on the index
            let (&packet_type_id, payload) = raw_bytes.split_first()?;
            let packet_type = get_packet_type_from_id(packet_type_id);
            return handle_receive_data(curr_mac,phys_addr,payload,peer_managers,driver,packet_type);
        },
        WirelessProtocol::Lora => {
            // Shared medium: anyone can transmit, so never trust the length
            if raw_bytes.len() < LORAHALOW_SOFTWARE_HEADER_SIZE {
                return None;
            }
            let packet_type = get_packet_type_from_id(raw_bytes[0]);
            let mut dst_mac: [u8;MAC_SIZE]= [0x00;MAC_SIZE];
            dst_mac.copy_from_slice(&raw_bytes[1..7]);
            let mut src_mac: [u8;MAC_SIZE]= [0x00;MAC_SIZE];
            src_mac.copy_from_slice(&raw_bytes[7..13]);
            // check if src_mac is the peer_macs
            if !peer_macs.contains(&src_mac) {
                return None
            }
            // software addressing: accept only frames for us (or broadcast)
            if dst_mac != curr_mac && dst_mac != BROADCAST_MAC {
                return None
            }
            return handle_receive_data(curr_mac,src_mac,&raw_bytes[LORAHALOW_SOFTWARE_HEADER_SIZE..],peer_managers,driver,packet_type);
        },
        WirelessProtocol::Halow => {
            if raw_bytes.len() <= HALOW_WIFI_MAC_HEADER_SIZE {
                return None;
            }
            let packet_type_id = raw_bytes[HALOW_WIFI_MAC_HEADER_SIZE];
            if packet_type_id > 2 {
                log::error!("Wrong packet type");
                return None;
            }
            let packet_type = get_packet_type_from_id(packet_type_id);
            
            let mut src_mac: [u8;MAC_SIZE]= [0x00;MAC_SIZE];
            src_mac.copy_from_slice(&raw_bytes[10..16]);
            // check if src_mac is the peer_macs
            if !peer_macs.contains(&src_mac) {
                return None
            }
            let mut dst_mac: [u8;MAC_SIZE] = [0x00;MAC_SIZE];
            dst_mac.copy_from_slice(&raw_bytes[4..10]);
            // check if dst mac is the local one or the broadcast address
            if packet_type as u8 == PacketType::Handshake as u8 {
                if dst_mac != curr_mac  {
                    return None
                }
            } else { // PacketType::Insecure
                if dst_mac != curr_mac && dst_mac != BROADCAST_MAC {
                    return None
                }
            }
            return handle_receive_data(curr_mac,phys_addr,&raw_bytes[HALOW_WIFI_MAC_HEADER_SIZE+1..],peer_managers,driver,get_packet_type_from_id(packet_type_id));
        },
    }

    

}


fn handle_receive_data(curr_mac: [u8;MAC_SIZE],
    src_mac: [u8;MAC_SIZE],
    data:&[u8] ,
    peer_managers: &mut std::collections::HashMap<[u8; MAC_SIZE], SecureManager>,
    driver: &mut Box<dyn WirelessDriver>,
    packet_type: PacketType
) -> Option<([u8; MAC_SIZE], Vec<u8>)> {
    if let Some(secure_manager) = peer_managers.get_mut(&src_mac) {
        match packet_type {
            PacketType::Insecure => {return None;}, // unexpected packet id
            _ => {}
        }
        match secure_manager.process_incoming(data) {
            Ok(ProcessResult::Data(plaintext)) => {
                if plaintext.is_empty(){
                    return None;
                }
                return Some((src_mac, plaintext));
            }

            Ok(ProcessResult::HandshakeResponse(resp)) => {
                // NOTE: do not change with send_wireless_data() because the session isn't established yet otherwise Handshake packet will be cached
                handle_send_data(curr_mac, src_mac, &resp, driver,PacketType::Handshake as u8);
                log::info!("Handshake sent");
                return None; 
            }

            Ok(ProcessResult::HandshakeComplete { packets_buffer }) => {
                log::info!("Secure session established with {:?}", src_mac);
                for pkt in packets_buffer {
                    send_wireless_data(driver,peer_managers,curr_mac,src_mac,&pkt);
                }
                return None
            }

            Err(e) => {
                log::error!("Security error from {:?}: {}", hex::encode(src_mac.clone()), e);
                return None;
            }
        }
    } else {
        // No secure manager exists for this MAC, return raw bytes
        match packet_type {
            PacketType::Insecure => {},
            _ => {return None;} // unexpected packet id
        }
        return Some((src_mac, data.to_vec()))
    }
}

/// Helper to get wireless driver. 
/// Note: We take ownership of Peripherals (or the specific parts) 
/// because drivers must own the hardware registers.
pub fn get_wireless_driver(
    config: ProtocolConfig
)-> Box<dyn WirelessDriver+ 'static> {
    let protocol: WirelessProtocol = config.protocol;
    let curr_mac = config.curr_mac;
    let peer_macs = config.peer_macs;
    let modem = config.modem;
    let nvs = config.nvs;
    let irq = config.irq;
    let reset = config.reset;
    let frequency = config.frequency;
    let shared_spi_bus = config.shared_spi_bus;
    let cs = config.cs;
    match protocol {
        WirelessProtocol::EspNow => {
            let wifi: Wifi<'_, 120> = Wifi::default(curr_mac, modem.expect("Modem is required for ESP-NOW"),nvs);
            for peer_mac in peer_macs {
                wifi.add_peer(peer_mac).expect("Failed to add peer");
            }
            Box::new(EspNowAdapter::new(wifi))
        }
        
        WirelessProtocol::Lora => {
            let bus = shared_spi_bus.expect("SPI Bus required for LoRa");
            let spi_device = SpiDeviceDriver::new(
                bus,
                None::<AnyIOPin>, // LoRa handles CS manually via PinDriver
                &SpiConfig::new().baudrate(10.MHz().into()),
            ).unwrap();

            Box::new(LoraDriver::new(spi_device, cs.expect("CS pin required for LoRa").into(), reset.expect("Reset pin required for LoRa").into(), frequency.unwrap_or(868_000_000)))
        }

        WirelessProtocol::Halow => {
            let bus = shared_spi_bus.expect("SPI Bus required for HaLow");

            let spi_device = SpiDeviceDriver::new(bus, Some(cs.expect("CS pin required for HaLow")), &SpiConfig::new().baudrate(20.MHz().into())).unwrap();

            Box::new(HalowDriver::new(spi_device, irq.expect("IRQ pin required for HaLow").into(),curr_mac))
        }
    }
}