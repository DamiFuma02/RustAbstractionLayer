//! Asynchronous ESP-NOW implementation.
//!
//! Partly taken from `esp-idf-svc::espnow`.

use core::fmt;
use esp_idf_hal::task::asynch::Notification;
use std::sync::Mutex as SyncMutex;

/// Maximum payload length.
pub const ESP_NOW_MAX_DATA_LEN: usize = esp_idf_sys::ESP_NOW_MAX_DATA_LEN_V2 as usize;
pub const ESP_NOW_MAC_HEADER_SIZE: usize = 24;
// 36 bytes (standard IEEE 802.11 Vendor Specific Action frame overhead)
pub const ESP_NOW_VENDOR_HEADER_SIZE: usize = ESP_NOW_MAC_HEADER_SIZE + 8 + 4;
// 7 bytes (ESP-NOW payload content header)
pub const ESP_NOW_PAYLOAD_CONTENT_HEADER:usize = 7;
pub const ESP_NOW_OVERHEAD_SIZE: usize = ESP_NOW_VENDOR_HEADER_SIZE+ESP_NOW_PAYLOAD_CONTENT_HEADER; //= 43

/// Broadcast address.
pub const BROADCAST_ADDRESS: [u8; 6] = [0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8, 0xffu8];

static RECEIVE_QUEUE: SyncMutex<heapless::spsc::Queue<ReceivedData, 32>> =
    SyncMutex::new(heapless::spsc::Queue::new());
static READ_NOTIFICATION: Notification = Notification::new();

pub struct AsyncEspNow;

impl AsyncEspNow {
    pub fn new() -> Self {
        unsafe {
            esp_idf_sys::esp_now_unregister_recv_cb();
            esp_idf_sys::esp_now_register_recv_cb(Some(rcv_cb))
        };

        Self
    }

    pub async fn receive(&self) -> ReceivedData {
        READ_NOTIFICATION.wait().await;
        let mut queue = RECEIVE_QUEUE.lock().unwrap();
        queue.dequeue().unwrap()
    }
}

impl Default for AsyncEspNow {
    fn default() -> Self {
        Self::new()
    }
}

#[derive(Debug, Clone, Copy)]
pub struct RxControlInfo {
    pub rssi: i32,
    pub rate: u32,
    pub sig_mode: u32,
    pub mcs: u32,
    pub cwb: u32,
    pub smoothing: u32,
    pub not_sounding: u32,
    pub aggregation: u32,
    pub stbc: u32,
    pub fec_coding: u32,
    pub sgi: u32,
    pub ampdu_cnt: u32,
    pub channel: u32,
    pub secondary_channel: u32,
    pub timestamp: u32,
    pub noise_floor: i32,
    pub ant: u32,
    pub sig_len: u32,
    pub rx_state: u32,
}

#[derive(Debug, Clone, Copy)]
pub struct ReceiveInfo {
    pub src_address: [u8; 6],
    pub dst_address: [u8; 6],
    pub rx_control: RxControlInfo,
}

#[derive(Clone, Copy)]
pub struct ReceivedData {
    pub len: u8,
    pub data: [u8; 256],
    pub info: ReceiveInfo,
}

impl ReceivedData {
    pub fn get_data(&self) -> &[u8] {
        &self.data[..self.len as usize]
    }
}

impl fmt::Debug for ReceivedData {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("ReceivedData")
            .field("data", &self.get_data())
            .field("info", &self.info)
            .finish()
    }
}

// +-------+
// | Utils |
// +-------+

unsafe extern "C" fn rcv_cb(
    esp_now_info: *const esp_idf_sys::esp_now_recv_info_t,
    data: *const u8,
    data_len: i32,
) {
    let src = [
        (*esp_now_info).src_addr.offset(0).read(),
        (*esp_now_info).src_addr.offset(1).read(),
        (*esp_now_info).src_addr.offset(2).read(),
        (*esp_now_info).src_addr.offset(3).read(),
        (*esp_now_info).src_addr.offset(4).read(),
        (*esp_now_info).src_addr.offset(5).read(),
    ];

    let dst = [
        (*esp_now_info).des_addr.offset(0).read(),
        (*esp_now_info).des_addr.offset(1).read(),
        (*esp_now_info).des_addr.offset(2).read(),
        (*esp_now_info).des_addr.offset(3).read(),
        (*esp_now_info).des_addr.offset(4).read(),
        (*esp_now_info).des_addr.offset(5).read(),
    ];

    let rx_cntl = (*esp_now_info).rx_ctrl;

    let rx_control = RxControlInfo {
        rssi: (*rx_cntl).rssi(),
        rate: (*rx_cntl).rate(),
        sig_mode: (*rx_cntl).sig_mode(),
        mcs: (*rx_cntl).mcs(),
        cwb: (*rx_cntl).cwb(),
        smoothing: (*rx_cntl).smoothing(),
        not_sounding: (*rx_cntl).not_sounding(),
        aggregation: (*rx_cntl).aggregation(),
        stbc: (*rx_cntl).stbc(),
        fec_coding: (*rx_cntl).fec_coding(),
        sgi: (*rx_cntl).sgi(),
        ampdu_cnt: (*rx_cntl).ampdu_cnt(),
        channel: (*rx_cntl).channel(),
        secondary_channel: (*rx_cntl).secondary_channel(),
        timestamp: (*rx_cntl).timestamp(),
        noise_floor: (*rx_cntl).noise_floor(),
        ant: (*rx_cntl).ant(),
        sig_len: (*rx_cntl).sig_len(),
        rx_state: (*rx_cntl).rx_state(),
    };

    let info = ReceiveInfo {
        src_address: src,
        dst_address: dst,
        rx_control,
    };
    let slice = core::slice::from_raw_parts(data, data_len as usize);
    let mut data = [0u8; 256];
    data[..slice.len()].copy_from_slice(slice);

    let mut queue = RECEIVE_QUEUE.lock().unwrap();

    if queue.is_full() {
        queue.dequeue();
    }

    queue
        .enqueue(ReceivedData {
            len: slice.len() as u8,
            data,
            info,
        })
        .unwrap();

    READ_NOTIFICATION.notify_lsb();
}
