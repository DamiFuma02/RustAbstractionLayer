use std::borrow::Borrow;
use sx127x_lora::LoRa;
use esp_idf_hal::spi::{SpiDeviceDriver, SpiDriver};
use esp_idf_hal::gpio::{Output, PinDriver, AnyIOPin};
use esp_idf_hal::delay::FreeRtos;
use crate::utilities::crypto::crypto::MAC_SIZE;
use crate::utilities::svc::wireless::{LORA_MTU, WirelessDriver};

// PacketType(1B) + DST_MAC + SRC_MAC 
pub const LORA_SOFTWARE_HEADER_SIZE: usize = 1+2*MAC_SIZE;
pub const LORA_PHYSICAL_HEADER_SIZE_BITS: usize = 20+16; // PHY header (explicit mode only) + Payload CRC (Optional)
pub struct LoraDriver<'a, T> 
where 
    T: Borrow<SpiDriver<'a>>,
{
    device: LoRa<
        SpiDeviceDriver<'a, T>, 
        PinDriver<'a, AnyIOPin, Output>, 
        PinDriver<'a, AnyIOPin, Output>, 
        FreeRtos
    >
}

impl<'a, T> LoraDriver<'a, T>
where 
    T: Borrow<SpiDriver<'a>>,
{
    pub fn new(
        spi_device: SpiDeviceDriver<'a, T>, 
        cs: AnyIOPin, 
        reset: AnyIOPin, 
        frequency: i64,
    ) -> Self {
        let cs_drv = PinDriver::output(cs).unwrap();
        let rst_drv = PinDriver::output(reset).unwrap();
        
        let mut device = LoRa::new(spi_device, cs_drv, rst_drv, frequency, FreeRtos)
            .expect("LoRa Init Failed");
        device.set_spreading_factor(8).ok();  // set 7 or 8 for reliability/speed
            
        Self { device }
    }
}

impl<'a, T> WirelessDriver for LoraDriver<'a, T>
where 
    T: Borrow<SpiDriver<'a>>,
{
    fn send_raw_bytes(&mut self, _target_mac_address: [u8; MAC_SIZE], data: &[u8]) -> Result<(), String> {
        if data.len() > self.max_payload_len() {
            return Err(format!("Data too long for LoRa: {} bytes", data.len()));
        }
        let mut payload = [0u8; LORA_MTU];
        payload[0..data.len()].copy_from_slice(data);
        self.device.transmit_payload( payload, data.len())
            .map_err(|e| format!("LoRa TX Error: {:?}", e))
    }

    fn max_payload_len(&self) -> usize {
        LORA_MTU 
    }

    fn receive(&mut self) -> Option<([u8; MAC_SIZE], Vec<u8>)> {
        if let Ok(size) = self.device.poll_irq(None) {
            if size > 0 { 
                if let Ok(buffer) = self.device.read_packet() {
                    let mut src_mac = [0u8; MAC_SIZE];
                    src_mac.copy_from_slice(&buffer[1+MAC_SIZE..1+2*MAC_SIZE]);
                    return Some((src_mac, buffer[..size].to_vec()));
                }
            }
        }
        None
    }
    
    fn get_current_protocol(&self) -> super::wireless::WirelessProtocol {
        super::wireless::WirelessProtocol::Lora
    }
}