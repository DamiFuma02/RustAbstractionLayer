use serde::{Serialize, Deserialize};
use serde_big_array::BigArray;
use chacha20poly1305::{XChaCha20Poly1305, XNonce, Tag,AeadInPlace, KeyInit};
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::ToEncodedPoint; 
use rand_core::OsRng;
use esp_idf_sys::esp_fill_random;
use hkdf::Hkdf;
use sha2::Sha256;
use zeroize::{Zeroize, ZeroizeOnDrop};
use std::fmt;
// use zeroize::{Zeroize};
use crate::utilities::svc::{espnow::ESP_NOW_OVERHEAD_SIZE, halow::{HALOW_AL_HEADER_SIZE, HALOW_WIFI_MAC_HEADER_SIZE}, lora::LORA_PHYSICAL_HEADER_SIZE_BITS, wireless::*};

pub const MAC_SIZE: usize = 6;
pub const PK_SIZE: usize = 33; // P-256 Compressed
pub const EXPECTED_PACKET_RATE: usize = 10000;  // packets/s
pub const EXPECTED_MAX_LIFESPAN: usize = 10;  // hours
pub const NONCE_HS: usize = 16;     // Handshake Nonce
pub const RANDOM_NONCE_SIZE: usize = 16;
pub const COUNTER_SIZE: usize = 8;   // 64 bit monotonic counter HKDF_portion || 0
// fix receive window to have u128 as a binary mask value 
// if mask[i] == 1, min+i received correctly, else not received yet
pub const RCV_DELTA_WINDOW: u64 = 128;   // 128 packets inside the reception window
pub const NONCE_DATA: usize = RANDOM_NONCE_SIZE + COUNTER_SIZE;   // XChaCha20 Nonce
pub const TAG_SIZE: usize = 16;     // Poly1305 Tag
pub const SAWL_OVERHEAD: usize = NONCE_DATA + TAG_SIZE; // Nonce (24) + TAG (16)
pub const SIG_SIZE: usize = 64;     // Ed25519 Signature
pub const SHA256_SIZE: usize=32;
pub const CHIP_ID_SIZE: usize = 32;
pub const SHARED_KEY_SIZE: usize=32;
pub const HANDSHAKE_CIPHERTEXT_SIZE: usize = CHIP_ID_SIZE+SIG_SIZE;
pub const LENGTH_PREFIX: usize = 2;    // bytes to represent the lenght of the plaintext without the padding

pub fn get_hkdf_derived_counter_bits_size(protocol: WirelessProtocol) -> usize {
    let total_packets;
    match protocol {
        WirelessProtocol::EspNow => {
            total_packets = EXPECTED_MAX_LIFESPAN as f64*3600.0*ESPNOW_BITRATE as f64 / (MIN_MTU as f64*8.0);   // expected 26bits
        },
        WirelessProtocol::Lora => {
            total_packets = EXPECTED_MAX_LIFESPAN as f64*3600.0*LORA_BITRATE as f64 / (MIN_MTU as f64*8.0); // expected 19bits
        },
        WirelessProtocol::Halow => {
            total_packets = EXPECTED_MAX_LIFESPAN as f64*3600.0*HALOW_BITRATE as f64 / (MIN_MTU as f64*8.0);    // expected 25bits
        },
    }
    let bit_size = total_packets.log2().ceil() as usize;  // to obtain bytes value
    assert!(bit_size>0 && bit_size<=COUNTER_SIZE*8);
    bit_size
}

pub fn get_max_delta_counter(protocol: WirelessProtocol) -> u64{
    let n_bits = get_hkdf_derived_counter_bits_size(protocol);
    // return 2^n -1 that is the max delta 
    return 2_u64.pow(n_bits as u32)-1;
}


/// ENCRYPTED_BLOCK_SIZE = LENGTH_PREFIX + len(plaintext) + padding
pub fn get_encrypted_block_size(protocol: WirelessProtocol) -> usize {
    match protocol {
        WirelessProtocol::EspNow => MIN_MTU - SAWL_OVERHEAD -ESP_NOW_OVERHEAD_SIZE-PACKET_TYPE_SIZE,
        WirelessProtocol::Lora => MIN_MTU - SAWL_OVERHEAD -LORAHALOW_SOFTWARE_HEADER_SIZE-LORA_PHYSICAL_HEADER_SIZE_BITS.div_ceil(8),
        WirelessProtocol::Halow => MIN_MTU - SAWL_OVERHEAD - LORAHALOW_SOFTWARE_HEADER_SIZE - HALOW_AL_HEADER_SIZE-HALOW_WIFI_MAC_HEADER_SIZE,
    }
}


pub enum CustomErrorCode{
    DecryptionFailed = 1,
    OutOfWindowPacket = 2,
    KeyExpired = 3,
    EncryptionFailed = 4,
    SessionUninitialized = 5,   // handles also key expired
    ResponderUnavailable = 6
}

pub struct CustomErrorStruct { 
    pub error_code: CustomErrorCode, 
    pub err_msg: String, 
    pub error_payload: Option<Vec<u8>> 
}

impl fmt::Display for CustomErrorStruct {
    fn fmt(&self, f: &mut fmt::Formatter) -> fmt::Result {
        write!(f, "{}", self.err_msg)?;
        return Ok(());
    }
}

pub struct SecureSession {
    cipher: XChaCha20Poly1305,
    ad_context: Vec<u8>, // [ProtocolID, MAC1 | MAC2 | CHIP_init | SID | RoleID]
    init_value: u64,
    pub send_counter: u64,
    pub max_valid_rcv_counter: u64,
    mask: u128, // Bit 0 corresponds to min_valid_rcv_counter
}

impl Zeroize for SecureSession {
    fn zeroize(&mut self) {
        self.ad_context.zeroize();
        self.send_counter.zeroize();
        self.max_valid_rcv_counter.zeroize();
        self.init_value.zeroize();
        // Note: The 'cipher' field is dropped and zeroized by its own crate.
    }
}

impl ZeroizeOnDrop for SecureSession {}


pub enum Role { 
    Initiator=0, 
    Responder=1
}

pub fn get_role_from_id(id: usize) -> Role{
    if id == 0{
        return Role::Initiator
    } else {
        return Role::Responder
    } 
}

pub fn get_role_id(role: &Role) -> usize{
    match role {
        Role::Initiator => 0,
        Role::Responder => 1,
    }
}



impl SecureSession {
    pub fn new(mut shared_secret: [u8; SHARED_KEY_SIZE], 
        ad_context: Vec<u8>,
        salt: Option<&[u8]>
    ) -> Result<Self, String> {
        let hk = Hkdf::<Sha256>::new(salt, &shared_secret);
        let mut session_key = [0u8; SHARED_KEY_SIZE];
        hk.expand(b"SAWL_V1_XCHACHA20_KEY", &mut session_key).map_err(|_| "session_key HKDF expansion failed".to_string())?;
        let cipher = XChaCha20Poly1305::new_from_slice(&session_key).map_err(|_| "Failed to initialize AEAD".to_string())?;
        let mut derived_counter = [0u8;COUNTER_SIZE];
        hk.expand(b"SAWL_V1_COUNTER", &mut derived_counter).map_err(|_| "session_id HKDF expansion failed".to_string())?;
        // set to 0 least significative bits
        let mut raw_counter = u64::from_be_bytes(derived_counter);
        let n_bits = get_hkdf_derived_counter_bits_size(get_protocol_from_id(ad_context[0]));
        let mask: u64 = !((1u64 << n_bits) - 1);  // (0xF...F0...0)
        let mut masked_value = raw_counter & mask;  // set to 0 the least n_bits significative bits
        raw_counter.zeroize();
        masked_value.zeroize();
        shared_secret.zeroize();
        session_key.zeroize();
        Ok(Self { cipher, 
            ad_context:ad_context,
            send_counter: masked_value, 
            max_valid_rcv_counter: masked_value, 
            init_value:masked_value, 
            mask: 0 
        })
    }


    fn check_incoming_counter(&mut self, incoming_counter: u64) -> Result<(),CustomErrorStruct>{
        let protocol = get_protocol_from_id(self.ad_context[0]);
        if incoming_counter > self.init_value+get_max_delta_counter(protocol){
            return Err(CustomErrorStruct { error_code: CustomErrorCode::OutOfWindowPacket, err_msg: "Packet received with greater epoch".to_string(), error_payload: None });
        }
        if incoming_counter < self.init_value{
            return Err(CustomErrorStruct { error_code: CustomErrorCode::OutOfWindowPacket, err_msg: "Packet received with smaller epoch".to_string(), error_payload: None });
        }
        if incoming_counter <= self.max_valid_rcv_counter {
            let offset = self.max_valid_rcv_counter-incoming_counter;
            if offset >= RCV_DELTA_WINDOW{
                return Err(CustomErrorStruct { error_code: CustomErrorCode::OutOfWindowPacket, err_msg: "Packet received with too small counter out of window".to_string(), error_payload: None });
            }
            if (self.mask & (1u128 << offset)) != 0 {
                return Err(CustomErrorStruct { error_code: CustomErrorCode::OutOfWindowPacket, err_msg: "Replay attack detected".to_string(), error_payload: None });
            }
        }
        Ok(())
    }

    fn update_sliding_window(&mut self, incoming_counter: u64){
        if incoming_counter > self.max_valid_rcv_counter{
            let offset = incoming_counter - self.max_valid_rcv_counter;
            if offset >= RCV_DELTA_WINDOW{
                self.mask = 1;
            } else {
                // shift the mask
                self.mask = (self.mask << offset) | 1;
            }
            self.max_valid_rcv_counter = incoming_counter;
        } else {
            // Fill a hole in the current window
            let offset = self.max_valid_rcv_counter - incoming_counter;
            self.mask |= 1u128 << offset;
        }
    }

    pub fn finalize_session(
        &mut self,
        handshake_transcript: [u8; SHA256_SIZE],
        initiator_chip_id: [u8;CHIP_ID_SIZE],
        responder_chip_id: [u8;CHIP_ID_SIZE],
        role: Role,
    ) {
        // add role information in the AD
        let dir_byte = match role {
            Role::Initiator => 0x01,
            Role::Responder => 0x02,
        };
        self.ad_context.extend_from_slice(&handshake_transcript);
        self.ad_context.extend_from_slice(&initiator_chip_id);
        self.ad_context.extend_from_slice(&responder_chip_id);
        self.ad_context.push(dir_byte);
    }

    /// Generates local ephemeral key for Handshake Step 1
    pub fn generate_handshake_keys() -> (EphemeralSecret, [u8; PK_SIZE]) {
        let secret = EphemeralSecret::random(&mut OsRng);
        
        // Convert public key to SEC1 Compressed format (33 bytes)
        let public_key = secret.public_key();
        let encoded = public_key.to_encoded_point(true); // true = compressed
        
        let mut key_bytes = [0u8; PK_SIZE];
        key_bytes.copy_from_slice(encoded.as_bytes());
        
        (secret, key_bytes)
    }

    

    pub fn encrypt(&mut self, plaintext: &mut [u8]) -> Result<([u8; NONCE_DATA],Vec<u8>, [u8; TAG_SIZE]), CustomErrorStruct> {  
        let protocol = get_protocol_from_id(self.ad_context[0]);
        if self.send_counter > self.init_value+get_max_delta_counter(protocol){
            return Err(CustomErrorStruct { error_code: CustomErrorCode::KeyExpired,err_msg: "Key expired".to_string(), error_payload: Some(plaintext.to_vec()) })
        }
        let protocol_id = self.ad_context[0];
        let encrypted_block_size:usize = get_encrypted_block_size(get_protocol_from_id(protocol_id));
        let max_user_data_len = encrypted_block_size-LENGTH_PREFIX;
        if plaintext.len() > max_user_data_len {
            return Err(CustomErrorStruct { error_code: CustomErrorCode::EncryptionFailed, err_msg: "Data too large".to_string(), error_payload: None });
        }
        let mut padded_buffer: Vec<u8> = Vec::new();
        let len_bytes = (plaintext.len() as u16).to_be_bytes();
        // plaintext lenght (2 bytes)
        padded_buffer.extend_from_slice(&len_bytes);
        // actual plaintext
        padded_buffer.extend_from_slice(&plaintext);
        // Random Padding
        let padding_start = 2 + plaintext.len();
        let padding_len = encrypted_block_size - padding_start;
        if padding_len > 0 {
            let mut random_padding  = vec![0u8; padding_len];
            unsafe {
                esp_idf_sys::esp_fill_random(
                    random_padding.as_mut_ptr() as *mut _,
                    padding_len
                );
            }
            padded_buffer.extend_from_slice(&random_padding);
        }
        // Construct Nonce (4 bytes counter + 20 bytes random padding)
        let mut nonce_bytes = [0u8; NONCE_DATA];
        nonce_bytes[0..COUNTER_SIZE].copy_from_slice(&self.send_counter.to_be_bytes());
        self.send_counter+=1;
        unsafe { esp_fill_random(nonce_bytes[COUNTER_SIZE..NONCE_DATA].as_mut_ptr() as *mut _, RANDOM_NONCE_SIZE); }        
        // Encrypt in place and return the 16-byte Poly1305 tag
        let tag = self.cipher.encrypt_in_place_detached(XNonce::from_slice(&nonce_bytes), &self.ad_context, &mut padded_buffer)
            .map_err(|e| CustomErrorStruct { error_code: CustomErrorCode::EncryptionFailed, err_msg: format!("Encryption failed {}",e.to_string()), error_payload: None })?;
        
        Ok((nonce_bytes, padded_buffer,tag.into()))
    }
    
    pub fn decrypt(&mut self, ciphertext: &mut [u8], nonce: &[u8; NONCE_DATA], tag: &[u8; TAG_SIZE]) -> Result<Vec<u8>, CustomErrorStruct> {
        // check if counter is valid in the window
        let mut counter_bytes = [0u8; COUNTER_SIZE];
        counter_bytes.copy_from_slice(&nonce[0..COUNTER_SIZE]);
        let incoming_counter = u64::from_be_bytes(counter_bytes);
        self.check_incoming_counter(incoming_counter)?;
        // potential valid packet
        // the counter needs to be verified with the TAG for the integrity check
        let protocol_id = self.ad_context[0];
        let encrypted_block_size:usize = get_encrypted_block_size(get_protocol_from_id(protocol_id));
        let max_user_data_len = encrypted_block_size-LENGTH_PREFIX;
        let mut peer_ad = self.ad_context.clone();
        let last_idx = peer_ad.len() - 1;
        peer_ad[last_idx] = if peer_ad[last_idx] == 0x01 { 0x02 } else { 0x01 };  // swap to match with the other peer role
        self.cipher.decrypt_in_place_detached(XNonce::from_slice(nonce), &peer_ad, ciphertext, Tag::from_slice(tag))
            .map_err(|e| CustomErrorStruct { error_code: CustomErrorCode::DecryptionFailed, err_msg: format!("Decryption/Authentication failed {}",e.to_string()).to_string(), error_payload: None })?;
        // read prefix lenght
        let mut len_bytes = [0u8; LENGTH_PREFIX];
        len_bytes.copy_from_slice(&ciphertext[0..LENGTH_PREFIX]);
        let actual_data_len = u16::from_be_bytes(len_bytes) as usize;
        if actual_data_len > max_user_data_len {
            return Err(CustomErrorStruct { error_code: CustomErrorCode::DecryptionFailed, err_msg: "Protocol Error: Illegal length prefix".into(), error_payload: None });
        }
        if ciphertext.len()<actual_data_len+LENGTH_PREFIX {
            return Err(CustomErrorStruct { error_code: CustomErrorCode::DecryptionFailed, err_msg: "Protocol Error: Received lenght information mismatch with ciphertext".into(), error_payload: None });
        }
        // packet is successfully received
        // now handle the current valid received counter updating mask and window
        self.update_sliding_window(incoming_counter);
        let mut plaintext = vec![0u8; actual_data_len];
        plaintext.copy_from_slice(&ciphertext[LENGTH_PREFIX..LENGTH_PREFIX + actual_data_len]);
        ciphertext.zeroize();
        if incoming_counter == self.init_value+get_max_delta_counter(get_protocol_from_id(protocol_id)){
            return Err(CustomErrorStruct { error_code: CustomErrorCode::KeyExpired, err_msg: "data received successfully, session will be reinitilazed in the next sending".to_string(), error_payload:  Some(plaintext)})
        }
        Ok(plaintext)
    }
}


#[derive(Serialize, Deserialize, Debug)]
pub enum Packet {
    HandshakeStep1 {
        #[serde(with = "BigArray")]
        initiator_public_key: [u8; PK_SIZE],
        initiator_nonce: [u8; NONCE_HS], 
    },
    HandshakeStep2 { 
        #[serde(with = "BigArray")]
        responder_public_key: [u8; PK_SIZE],
        responder_nonce: [u8; NONCE_HS],
        #[serde(with = "BigArray")]
        ciphertext: [u8; HANDSHAKE_CIPHERTEXT_SIZE], // Encrypted [ChipID(32) + Signature(64)]
        tag: [u8; TAG_SIZE],
    },
    HandshakeStep3 {
        #[serde(with = "BigArray")]
        ciphertext: [u8; HANDSHAKE_CIPHERTEXT_SIZE], // Encrypted [ChipID(32) + Signature(64)]
        tag: [u8; TAG_SIZE],
    },
    HandshakeACK {
        #[serde(with = "serde_bytes")]
        ciphertext: [u8; SHA256_SIZE],
        tag: [u8; TAG_SIZE],
    },
    SecureData {
        nonce: [u8; NONCE_DATA], 
        #[serde(with = "serde_bytes")]
        ciphertext: Vec<u8>,
        tag: [u8; TAG_SIZE],
    },
}


#[derive(Serialize, Deserialize, Debug)]
pub struct EncryptedPacket {
    pub nonce: [u8; NONCE_DATA], // XChaCha20 192-bit nonce
    pub ciphertext: Vec<u8>,
    pub tag: [u8; TAG_SIZE],
}