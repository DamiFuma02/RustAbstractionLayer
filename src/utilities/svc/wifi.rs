//! Wi-Fi communication interface.

use crate::utilities::{crypto::crypto::MAC_SIZE, svc::espnow::ESP_NOW_MAX_DATA_LEN};
use esp_idf_hal::modem;
use esp_idf_svc::{espnow, eventloop::EspSystemEventLoop, nvs::EspDefaultNvsPartition, wifi};
use esp_idf_sys::EspError;
use std::{
    collections::VecDeque, 
    time::Instant,
    sync::mpsc::{Receiver},
};
use crate::utilities::svc::wireless::{WirelessDriver,ESPNOW_MTU};

/// Wi-Fi channel used by ESP-NOW. All peers must use the same channel.
pub const WIFI_CHANNEL: u8 = 1;




/// Types of Wi-Fi protocols.
#[derive(PartialEq)]
pub enum Protocol {
    /// 802.11b LR.
    LongRange,
    /// 802.11b/g/n.
    Default,
}

pub struct Wifi<'a, const BUFFER_SIZE: usize = 250> {
    // Wifi driver
    #[allow(dead_code)]
    wifi_driver: wifi::WifiDriver<'a>,
    // ESP-NOW driver.
    pub(super) esp_now: espnow::EspNow<'a>,
    // Buffer for send function
    buffer: VecDeque<Vec<u8>>,
    // Next data to be sent
    data: Vec<u8>,
    // Timeout for send function
    time_out: Instant,
}

impl<const BUFFER_SIZE: usize> Wifi<'_, BUFFER_SIZE> {
    /// Creates a new Wifi instance.
    pub fn new(
        mac_address: [u8; MAC_SIZE],
        protocol: Protocol,
        modem: modem::Modem,
        nvs: Option<EspDefaultNvsPartition>,
        sys_loop: EspSystemEventLoop,
    ) -> Self {
        // Set the MAC address.
        unsafe {
            esp_idf_sys::esp_base_mac_addr_set(mac_address.as_ptr());
        }

        // Create a WifiDriver instance.
        let mut driver = wifi::WifiDriver::new(modem, sys_loop, nvs).unwrap();

        // Wi-Fi interface configuration
        // TODO: Add configuration options.
        let station_config = wifi::Configuration::Client(wifi::ClientConfiguration::default());

        // Set the desired configuration.
        driver.set_configuration(&station_config).unwrap();

        // Set the protocol.
        let mut bitmap = (esp_idf_sys::WIFI_PROTOCOL_11B
            | esp_idf_sys::WIFI_PROTOCOL_11G
            | esp_idf_sys::WIFI_PROTOCOL_11N) as u8;
        if protocol == Protocol::LongRange {
            bitmap |= esp_idf_sys::WIFI_PROTOCOL_LR as u8;
        }

        unsafe {
            esp_idf_sys::esp_wifi_set_protocol(esp_idf_sys::wifi_interface_t_WIFI_IF_STA, bitmap);
        }

        // Wi-Fi start
        driver.start().unwrap();

        Wifi {
            wifi_driver: driver,
            esp_now: espnow::EspNow::take().unwrap(),
            buffer: VecDeque::new(),
            data: Vec::with_capacity(ESP_NOW_MAX_DATA_LEN),
            time_out: Instant::now(),
        }
    }

    pub fn default(mac_address: [u8; MAC_SIZE], modem: modem::Modem,nvs: Option<EspDefaultNvsPartition>) -> Self {
        Self::new(
            mac_address,
            Protocol::LongRange,
            modem,
            nvs,
            EspSystemEventLoop::take().unwrap(),
        )
    }

    /// Add new peer.
    // TODO: Add encryption option and channel option.
    pub fn add_peer(&self, target_mac: [u8; MAC_SIZE]) -> Result<(), EspError> {
        self.esp_now.add_peer(espnow::PeerInfo {
            channel: WIFI_CHANNEL,
            ifidx: esp_idf_sys::wifi_interface_t_WIFI_IF_STA,
            encrypt: false,
            peer_addr: target_mac,
            ..Default::default()
        })
    }

    /// Get the info about a peer with a given MAC address.
    pub fn get_peer_info(&self, mac_address: [u8; MAC_SIZE]) -> Result<espnow::PeerInfo, EspError> {
        self.esp_now.get_peer(mac_address)
    }

    /// Delete a peer with a given MAC address.
    pub fn delete_peer(&self, mac_address: [u8; MAC_SIZE]) -> Result<(), EspError> {
        self.esp_now.del_peer(mac_address)
    }

    /// Send raw data to a peer with a given MAC address.
    pub fn send_raw(&self, target_mac_address: [u8; MAC_SIZE], data: &[u8]) -> Result<(), EspError> {
        self.esp_now.send(target_mac_address, data)
    }

    /// Appends a payload to the aggregation buffer and packs as many queued payloads as fit
    /// into the next ESP-NOW frame.
    ///
    /// NOTE: payloads are concatenated, so they must be self-delimiting (e.g. postcard/COBS
    /// encoded or length-prefixed) for the receiver to split them again.
    fn update_buffers(&mut self, payload: &[u8]) {
        if payload.len() > ESP_NOW_MAX_DATA_LEN {
            log::warn!("Payload of {} bytes exceeds the ESP-NOW limit, dropping it", payload.len());
        } else if self.buffer.len() < BUFFER_SIZE {
            self.buffer.push_back(payload.to_vec());
        } else {
            log::warn!("Wifi buffer is full, dropping payload");
        }

        // Add payloads until the maximum data length is reached or the buffer is empty
        while let Some(front) = self.buffer.front() {
            if self.data.len() + front.len() > ESP_NOW_MAX_DATA_LEN {
                break;
            }
            if let Some(next) = self.buffer.pop_front() {
                self.data.extend(next);
            }
        }
    }

    /// Sends a payload to a peer with a given MAC address.
    /// Data is sent immediately after the function is called. If the
    /// wifi driver is busy then payloads will be sent in chunks (of
    /// maximum 250 bytes). If the wifi driver can't keep up with the
    /// data rate then the data will be buffered and eventually dropped.
    pub fn send(&mut self, target_mac_address: [u8; MAC_SIZE], payload: &[u8]) -> Result<(), EspError> {
        self.update_buffers(payload);
        self.esp_now.send(target_mac_address, &self.data)?;
        // If the data was sent successfully then clear the data buffer
        self.data.clear();
        Ok(())
    }

    /// Queues several payloads and sends as many as fit in one ESP-NOW frame.
    pub fn send_multiple(&mut self, target_mac_address: [u8; MAC_SIZE], payloads: &[Vec<u8>]) {
        for payload in payloads {
            self.update_buffers(payload)
        }
        if let Ok(()) = self.esp_now.send(target_mac_address, &self.data) {
            self.data.clear();
        }
    }

    /// Sends payloads to a peer with a given MAC address.
    /// Data is sent when the espnow frame is full or after a 100 ms timeout.
    /// If the wifi driver is busy the data will be buffered and eventually dropped.
    pub fn send_buffered(&mut self, target_mac_address: [u8; MAC_SIZE], payload: &[u8]) {
        self.update_buffers(payload);
        let frame_full = self
            .buffer
            .front()
            .is_some_and(|front| self.data.len() + front.len() > ESP_NOW_MAX_DATA_LEN);
        // TODO: add custom timeout
        if frame_full || self.time_out.elapsed().as_millis() > 100 {
            if let Ok(()) = self.esp_now.send(target_mac_address, &self.data) {
                self.data.clear();
                self.time_out = Instant::now();
            }
        }
    }

    pub fn register_recv_cb<'a, C: FnMut(&espnow::ReceiveInfo, &[u8]) + Send + 'a>(
        &self,
        callback: C,
    ) {
        self.esp_now.register_recv_cb(callback).unwrap();
    }

    pub fn register_send_cb<'a, C: FnMut(&[u8], espnow::SendStatus) + Send + 'a>(
        &self,
        callback: C,
    ) {
        self.esp_now.register_send_cb(callback).unwrap();
    }
}



pub struct EspNowAdapter<'a, const B: usize> {
    wifi_driver: Wifi<'a, B>,
    rx_queue: Receiver<([u8; MAC_SIZE], Vec<u8>)>,
}

impl<'a, const B: usize> EspNowAdapter<'a, B> {
    pub fn new(wifi: Wifi<'a, B>) -> Self {
        let (tx, rx) = std::sync::mpsc::sync_channel::<( [u8; MAC_SIZE], Vec<u8> )>(1024);
        
        // Bridge your existing callback system to the trait's polling system
        wifi.register_recv_cb(move |info, data| {
            let _ = tx.send((*info.src_addr, data.to_vec()));
        });

        Self {
            wifi_driver: wifi,
            rx_queue: rx,
        }
    }
}



impl<'a, const B: usize> WirelessDriver for EspNowAdapter<'a, B> {

    fn send_raw_bytes(&mut self, addr: [u8; MAC_SIZE], data: &[u8]) -> Result<(), String> {
        self.wifi_driver.send_raw(addr, data).map_err(|e| e.to_string())
    }

    fn max_payload_len(&self) -> usize {
        ESPNOW_MTU // ESP-NOW limit
    }
    fn receive(&mut self) -> Option<([u8; MAC_SIZE], Vec<u8>)> {
        self.rx_queue.try_recv().ok() 
    }
    
    fn get_current_protocol(&self) -> super::wireless::WirelessProtocol {
        super::wireless::WirelessProtocol::EspNow
    }
}

