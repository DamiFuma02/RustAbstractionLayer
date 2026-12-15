use std::borrow::Borrow;
use esp_idf_hal::spi::{SpiDeviceDriver, SpiDriver};
use esp_idf_hal::gpio::{PinDriver, AnyIOPin, Input};
use crate::utilities::crypto::crypto::MAC_SIZE;
use crate::utilities::svc::wireless::{HALOW_MTU, WirelessDriver};

// --- NRC7292 SPI & Wi-Fi Constants ---
pub const HALOW_AL_HEADER_SIZE: usize = 8;  // NRC7292 Adaptation Layer Header
pub const HALOW_WIFI_MAC_HEADER_SIZE: usize = 24; // 802.11ah MAC Header

pub struct HalowDriver<'a, T> 
where 
    T: Borrow<SpiDriver<'a>>,
{
    spi_device: SpiDeviceDriver<'a, T>,
    irq: PinDriver<'a, AnyIOPin, Input>,
    local_mac: [u8; MAC_SIZE],
}

impl<'a, T> HalowDriver<'a, T>
where 
    T: Borrow<SpiDriver<'a>>,
{
    pub fn new(spi_device: SpiDeviceDriver<'a, T>, irq_pin: AnyIOPin,local_mac: [u8; MAC_SIZE]) -> Self {
        let irq = PinDriver::input(irq_pin).unwrap();
        Self { spi_device, irq ,local_mac}
    }

    fn build_wifi_header(&self, target: [u8; MAC_SIZE]) -> [u8; HALOW_WIFI_MAC_HEADER_SIZE] {
        let mut header = [0u8; HALOW_WIFI_MAC_HEADER_SIZE];
        header[0] = 0x08; // Type: Data, Subtype: 0
        header[1] = 0x00; // To DS: 0, From DS: 0 (Standard for IBSS/Direct)
        header[4..10].copy_from_slice(&target);          // Addr1: Destination
        header[10..16].copy_from_slice(&self.local_mac); // Addr2: Source
        header[16..22].copy_from_slice(&[0xFF; MAC_SIZE]);       // Addr3: BSSID (Wildcard)
        
        header[22] = 0x00; 
        header[23] = 0x00;
        header
    }
}

impl<'a, T> WirelessDriver for HalowDriver<'a, T>
where 
    T: Borrow<SpiDriver<'a>>,
{
    fn send_raw_bytes(&mut self, target_mac_address: [u8; MAC_SIZE], data: &[u8]) -> Result<(), String> {
        if data.len() + HALOW_AL_HEADER_SIZE + HALOW_WIFI_MAC_HEADER_SIZE > self.max_payload_len() {
            return Err("Payload exceeds HaLow MTU".into());
        }
        let wifi_header = self.build_wifi_header(target_mac_address);
        // Prepend NRC7292 SPI Adaptation Layer (AL) Header
        // [Length (2B) | Flags (2B) | Reserved (4B)]
        let total_len = (HALOW_WIFI_MAC_HEADER_SIZE + data.len()) as u16;
        let mut al_header = [0u8; HALOW_AL_HEADER_SIZE];
        al_header[0..2].copy_from_slice(&total_len.to_le_bytes());
        al_header[2] = 0x01; // Type: Data Packet
        // Construct final SPI buffer
        let mut spi_buffer = Vec::with_capacity(HALOW_AL_HEADER_SIZE + HALOW_WIFI_MAC_HEADER_SIZE + data.len());
        spi_buffer.extend_from_slice(&al_header);
        spi_buffer.extend_from_slice(&wifi_header);
        spi_buffer.extend_from_slice(data);
        self.spi_device.write(&spi_buffer).map_err(|e| e.to_string())
    }

    fn max_payload_len(&self) -> usize {
        HALOW_MTU // HaLow max 
    }

    fn receive(&mut self) -> Option<([u8; MAC_SIZE], Vec<u8>)> {
        if self.irq.is_high() {
            let mut al_header = [0u8; HALOW_AL_HEADER_SIZE];
            self.spi_device.read(&mut al_header).ok()?;
            let packet_len = u16::from_le_bytes([al_header[0], al_header[1]]) as usize;
            if packet_len > (HALOW_WIFI_MAC_HEADER_SIZE + HALOW_MTU) || packet_len < HALOW_WIFI_MAC_HEADER_SIZE {
                return None; // Corrupt length
            }
            let mut frame_buffer = vec![0u8; packet_len];
            self.spi_device.read(&mut frame_buffer).ok()?;
            let mut src_mac = [0u8; MAC_SIZE];
            src_mac.copy_from_slice(&frame_buffer[10..16]); // Addr2 is Source in IBSS
            let payload = frame_buffer.to_vec();
            return Some((src_mac, payload));
        }
        None
    }
    
    fn get_current_protocol(&self) -> super::wireless::WirelessProtocol {
        super::wireless::WirelessProtocol::Halow
    }
}