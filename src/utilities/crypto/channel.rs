use std::collections::{HashMap, VecDeque};
use std::time::{Instant, Duration};
use esp_idf_sys::esp_fill_random;
use chacha20poly1305::{AeadInPlace, KeyInit, XChaCha20Poly1305, XNonce,Tag};
use hkdf::Hkdf;
use p256::ecdh::EphemeralSecret;
use p256::elliptic_curve::sec1::ToEncodedPoint;
use postcard::{to_allocvec};
use sha2::{Digest, Sha256};
use zeroize::Zeroize;
use crate::utilities::crypto::crypto::{CHIP_ID_SIZE, CustomErrorCode, CustomErrorStruct, HANDSHAKE_CIPHERTEXT_SIZE, MAC_SIZE, NONCE_DATA, NONCE_HS, PK_SIZE, Packet, Role, SHA256_SIZE, SHARED_KEY_SIZE, SIG_SIZE, SecureSession, TAG_SIZE, get_role_id};
use crate::utilities::svc::wireless::{WirelessProtocol, get_protocol_from_id, get_protocol_mtu};
use ed25519_dalek::{Signature, Signer, Verifier, SigningKey, VerifyingKey};


#[derive(Zeroize)]
pub enum SessionState {
    Uninitialized,
    SentStep1 { 
        #[zeroize(skip)]  // handled internally
        initiator_secret: EphemeralSecret, 
        initiator_nonce: [u8; NONCE_HS],
        h1_initiator_transcript: [u8; SHA256_SIZE]
    },
    SentStep2 { 
        #[zeroize(skip)]  // handled internally
        hs_cipher: XChaCha20Poly1305, 
        pending_session: SecureSession,        
        responder_nonce: [u8; NONCE_HS], 
        initiator_nonce: [u8; NONCE_HS],
        h2_responder_transcript: [u8; SHA256_SIZE]
    },
    SentStep3 {
        #[zeroize(skip)]  // handled internally
        hs_cipher: XChaCha20Poly1305, 
        pending_session: SecureSession,        
        responder_nonce: [u8; NONCE_HS], 
        initiator_nonce: [u8; NONCE_HS],  
        final_transcript: [u8; SHA256_SIZE]     
    },
    Established(SecureSession),
}

impl ToString for SessionState{
    fn to_string(&self) -> String {
        match self{
            SessionState::Uninitialized => "Uninitialized".to_string(),
            SessionState::SentStep1 { initiator_secret: _, initiator_nonce: _, h1_initiator_transcript: _ } => "SentStep1".to_string(),
            SessionState::SentStep2 { hs_cipher: _, pending_session: _, responder_nonce: _, initiator_nonce: _, h2_responder_transcript: _ } => "SentStep2".to_string(),
            SessionState::Established(_) => {"Established".to_string()},
            SessionState::SentStep3 { hs_cipher: _, pending_session: _, responder_nonce: _, initiator_nonce: _, final_transcript:_ } => {"SentStep3".to_string()},
        }
    }
}

pub enum ProcessResult {
    Data(Vec<u8>),              // Decrypted plaintext for the app
    HandshakeResponse(Vec<u8>), // Bytes that MUST be sent back to the peer
    HandshakeComplete{           // handles handhhake completion for both roles
        packets_buffer: Vec<Vec<u8>>,     // buffer with packets to send/receive depending on the role
    },          
}

/// TODO: these values are the average on different tests on esp32 boards
/// the process_incoming takes these amounts of time for the hs packets
/// hs1: 377.98ms (Init:Resp)
/// hs2: 422.28ms (Resp:Init)
/// hs3: 50.56ms  (Init:Resp)
/// hs4 ACK: 2.19ms (Resp:Init)
/// It generate the minimum time required to elapse before receiving another hs packet
/// considering the cumulative time in case of hs3 and hs4 since they are sent only once
/// and if dropped the session is reset to Uninitialized
pub fn get_handshake_timeout(protocol: WirelessProtocol,hs_id:usize) -> Duration{
    // times in ms of process_incoming for hs1,hs2,hs3,hs4(ack) packets
    let times_ms_hspackets: Vec<u64> = vec![370,420,45,2];
    // determine the cumulative time of process_incoming for all previous packets of the current one
    let mut total_time=0;
    for i in 0..(hs_id+1){
        total_time += times_ms_hspackets[i];
    }
    // the for loop resembles this logic
    /* if hs_id == 0{
        // minimum time to handle process incoming hs1, to not cause overload of hs1 requests
        Duration::from_millis(times_ms_hspackets[0])
    } else if hs_id == 1{ 
        // minimum time for the initiator to wait for another hs2
        // since responder takes 370ms to process incoming hs1 and then other time to send back hs2
        Duration::from_millis(times_ms_hspackets[0]+times_ms_hspackets[1])
    } else if hs_id == 2{ 
        // responder needs to wait the time to process hs1,hs2,hs3 before processing another hs3
        Duration::from_millis(370+420+45)  // sum also the time for the hs1 packet
    } else {  // if hs_id == 3
        // initiator needs to wait the time for hs1, hs2, hs3 and hs4 before processing another hs4
        Duration::from_millis(370+420+45+2)   // sum also the time for the hs2 packet
    } */
    // TODO: introduce logic to measure time for the transmission of the packet
    match protocol {
        WirelessProtocol::EspNow => {
            // using espnow in close range (10m) we can assume ms for the transmission time
            Duration::from_millis(total_time)
        },
        WirelessProtocol::Lora => Duration::from_secs(10),
        WirelessProtocol::Halow => Duration::from_secs(7),
    }
}

const SESSION_IDLE_TIMEOUT: Duration = Duration::from_secs(5);  // minimize packet loss

/// Constants based on Stallings' principle of "Least Privilege" for resources
const HEAP_ALLOCATION_BUDGET: usize = 120_000; // 120KB of 512KB total reserved for wireless buffers 
const VEC_OVERHEAD: usize = 32; // Metadata overhead for Vec and heap headers
pub fn get_max_buffer_size(protocol_map: HashMap<u8, (Vec<[u8; 6]>,Vec<bool>)>) -> usize {
    let mut buffer_size:usize=0;
    for (protocol_id,peers_config) in protocol_map {
        let protocol = get_protocol_from_id(protocol_id);
        let mtu = get_protocol_mtu(protocol);
        let mut protocol_cost: usize = 0;
        let peer_macs = peers_config.0;
        let peer_security_flags = peers_config.1;
        assert_eq!(peer_macs.len(),peer_security_flags.len());
        for i in 0..peer_macs.len() {
            if !peer_security_flags[i] {continue;}
            protocol_cost += mtu+VEC_OVERHEAD ;
        }
        buffer_size+=protocol_cost;
    }
    if buffer_size == 0 {
        return 0;   
    }
    // divide by two to handle both send and receive
    return HEAP_ALLOCATION_BUDGET / (2 * buffer_size);
}

#[derive(Clone)]
pub struct HandshakeTranscript {
    hasher: Sha256,
}

impl HandshakeTranscript {
    pub fn new(ad_context: &[u8]) -> Self {
        let mut hasher = Sha256::new();
        hasher.update(b"SAWL_V1_TRANSCRIPT"); // Domain Separation
        hasher.update(ad_context);
        Self { hasher }
    }

    /// Update the transcript with the raw bytes of a packet
    pub fn update(&mut self, packet_bytes: &[u8]) {
        self.hasher.update(packet_bytes);
    }

    /// Finalize the hash for signing/verifying
    pub fn finalize(mut self, role_tag: u8) -> [u8; SHA256_SIZE] {
        self.hasher.update(&[role_tag]);
        let result = self.hasher.finalize();
        let mut hash = [0u8; SHA256_SIZE];
        hash.copy_from_slice(&result);
        hash
    }
}
pub struct SecureManager {
    pub peer_mac: [u8; 6],
    local_chip_id: [u8; CHIP_ID_SIZE],
    pub ad_context: Vec<u8>, // [ProtocolID, MAC1 | MAC2 ]  MACs ordered in ascengin order to ensure determinism
    local_signing_key: SigningKey,       // long-term private key
    peer_verifying_key: VerifyingKey,    // The only public key we trust
    pub states: Vec<SessionState>,
    pub last_handshake_attempts: Vec<Vec<Option<Instant>>>,
    pub last_activities: Vec<Option<Instant>>,
    pending_buffer_send: VecDeque<Vec<u8>>, // Buffer for out-of-order packets during handshake
    pub max_buffer_capacity: usize,
    handshake_hashers: Vec<HandshakeTranscript>,
    init_retries: u8,   // set max retries as the Initiator, if reached there are some problems with the responder
}

const MAX_INIT_RETRIES:u8 = 5;

impl SecureManager {
    pub fn new(peer_mac: [u8; MAC_SIZE],ad_context: Vec<u8>, local_signing_key: SigningKey, peer_verifying_key: VerifyingKey, local_chip_id: [u8; CHIP_ID_SIZE], max_buffer_capacity: usize) -> Self {
        Self {
            states: vec![SessionState::Uninitialized,SessionState::Uninitialized],
            peer_mac,
            ad_context:ad_context.clone(),
            local_signing_key: local_signing_key,
            peer_verifying_key: peer_verifying_key,
            local_chip_id: local_chip_id,
            last_handshake_attempts: vec![vec![None,None,None,None],vec![None,None,None,None]],
            last_activities: vec![None,None],
            pending_buffer_send: VecDeque::new(),
            max_buffer_capacity,
            handshake_hashers: vec![HandshakeTranscript::new(&ad_context.clone()),HandshakeTranscript::new(&ad_context.clone())],
            init_retries: 0
        }
    }

    /// Check if the specified session has timed out and clear it
    pub fn is_timed_out(&mut self, role_id: usize) -> bool {
        let now = Instant::now();
        let mut should_reset = false;
        let state: &SessionState = &self.states[role_id];
        match state{
            SessionState::Uninitialized => {},
            SessionState::Established(_secure_session) => {
                if let Some(last_activity) = self.last_activities[role_id] { 
                    if now.duration_since(last_activity) > SESSION_IDLE_TIMEOUT {
                        log::info!("Current incoming Session idle timeout. Dropping keys.");
                        should_reset = true;
                    }
                }
            },
            _ => {
                let protocol = get_protocol_from_id(self.ad_context[0]);
                let hs_id = match state{
                    SessionState::SentStep1 { initiator_secret: _, initiator_nonce: _, h1_initiator_transcript: _ } => {2},  // expected hs2
                    SessionState::SentStep2 { hs_cipher: _, pending_session: _, responder_nonce: _, initiator_nonce: _, h2_responder_transcript: _ } => {3},  // expected hs3
                    SessionState::SentStep3 { hs_cipher: _, pending_session: _, responder_nonce: _, initiator_nonce: _, final_transcript:_ } => {4}, // expected hs4 (ACK)
                    _ => {0}  // unused
                } -1;
                if let Some(start) = self.last_handshake_attempts[role_id][hs_id] {
                    if now.duration_since(start) > get_handshake_timeout(protocol,hs_id) {
                        log::warn!("Handshake {} timed out with. Resetting state of current incoming session",hs_id+1);
                        should_reset = true;
                    }
                }
            }
        }
        if should_reset{
            self.reset_session(role_id);
        }
        return should_reset;
    }

    pub fn reset_session(&mut self, role_id: usize){
        self.states[role_id] = SessionState::Uninitialized;
        self.handshake_hashers[role_id] = HandshakeTranscript::new(&self.ad_context.clone());
        self.last_activities[role_id] = None;
        self.last_handshake_attempts[role_id] = vec![None,None,None,None];
        // dont clear buffer to reuse them in the new session
        /* let role = get_role_from_id(role_id);
        match role{
            Role::Initiator => {
                self.pending_buffer_send.clear();
            },
            _ => {} // no receiving buffer
        } */
    }

    pub fn mark_activity(&mut self,role_id: usize){
        self.last_activities[role_id] = Some(Instant::now());
    }

    fn encrypt_auth_payload(
        &self,
        hs_cipher: &XChaCha20Poly1305,
        sig_payload: &[u8; SHA256_SIZE],
        initiator_nonce: &[u8; NONCE_HS],
        responder_nonce: &[u8; NONCE_HS],
        ad_role: Role
    ) -> Result<([u8; HANDSHAKE_CIPHERTEXT_SIZE],[u8; TAG_SIZE]), String> {
        let local_chip_id = self.local_chip_id;
        let signature = self.local_signing_key.sign(sig_payload);

        let mut buffer = [0u8; HANDSHAKE_CIPHERTEXT_SIZE]; // capacity(CHIP_ID_SIZE + SIG_SIZE)
        buffer[0..CHIP_ID_SIZE].copy_from_slice(&local_chip_id);
        buffer[CHIP_ID_SIZE..HANDSHAKE_CIPHERTEXT_SIZE].copy_from_slice(&signature.to_bytes());

        let mut hs_nonce = [0u8; NONCE_DATA];
        // read the rightmost portion of nonces to ensure that TRNG warmedup
        let start_idx = NONCE_HS-(NONCE_DATA/2);
        hs_nonce[0..(NONCE_DATA/2)].copy_from_slice(&initiator_nonce[start_idx..NONCE_HS]);
        hs_nonce[(NONCE_DATA/2)..NONCE_DATA].copy_from_slice(&responder_nonce[start_idx..NONCE_HS]);

        let mut associated_data = Vec::new();
        associated_data.extend_from_slice(&self.ad_context);
        associated_data.push(ad_role as u8);
        let tag = hs_cipher.encrypt_in_place_detached(
            XNonce::from_slice(&hs_nonce),
            &associated_data, // No AD for this temporary envelope
            &mut buffer
        ).map_err(|_| "Handshake Encryption Failed".to_string())?;

        Ok((buffer, tag.into()))
    }

    /// Decrypts and parses the ChipID and Signature from the peer
    fn decrypt_auth_payload(
        &self,
        hs_cipher: &XChaCha20Poly1305,
        ciphertext: &mut [u8;HANDSHAKE_CIPHERTEXT_SIZE],
        tag: &[u8; TAG_SIZE],
        initiator_nonce: &[u8; NONCE_HS], 
        responder_nonce: &[u8; NONCE_HS], 
        ad_role: Role
    ) -> Result<([u8; CHIP_ID_SIZE], [u8; SIG_SIZE]), String> {
        
        let mut aead_nonce = [0u8; NONCE_DATA];
        // read the rightmost portion of nonces to ensure that TRNG warmedup
        let start_idx = NONCE_HS-(NONCE_DATA/2);
        aead_nonce[0..(NONCE_DATA/2)].copy_from_slice(&initiator_nonce[start_idx..NONCE_HS]);
        aead_nonce[(NONCE_DATA/2)..NONCE_DATA].copy_from_slice(&responder_nonce[start_idx..NONCE_HS]);

        let mut associated_data=Vec::new();
        associated_data.extend_from_slice(&self.ad_context);
        associated_data.push(ad_role as u8);
        hs_cipher.decrypt_in_place_detached(
            XNonce::from_slice(&aead_nonce),
            &associated_data,
            ciphertext,
            Tag::from_slice(tag)
        ).map_err(|_| "Handshake Decryption Failed: Identity could not be verified".to_string())?;

        let mut chip_id = [0u8; CHIP_ID_SIZE];
        chip_id.copy_from_slice(&ciphertext[0..CHIP_ID_SIZE]);
        
        let mut signature = [0u8; SIG_SIZE];
        signature.copy_from_slice(&ciphertext[CHIP_ID_SIZE..(HANDSHAKE_CIPHERTEXT_SIZE)]);

        Ok((chip_id, signature))
    }

    /// Authenticated Handshake with Nonce (Challenge-Response)
    pub fn create_authenticated_handshake(&mut self) -> Result<Vec<u8>, String> {
        let mut local_nonce = [0u8; NONCE_HS];
        unsafe { esp_fill_random(local_nonce.as_mut_ptr() as *mut core::ffi::c_void, NONCE_HS); }
        let (secret, pub_bytes) = SecureSession::generate_handshake_keys();
        let packet = Packet::HandshakeStep1 { initiator_public_key: pub_bytes, initiator_nonce: local_nonce};
        let encoded = to_allocvec(&packet).map_err(|e| e.to_string())?;
        let curr_role = Role::Initiator;
        let role_id = get_role_id(&curr_role);
        self.handshake_hashers[role_id].update(&encoded);  // include p_i and n_i
        let h1_initiator_transcript = self.handshake_hashers[role_id].clone().finalize(Role::Initiator as u8);
        self.states[role_id] = SessionState::SentStep1{initiator_secret: secret,initiator_nonce: local_nonce, h1_initiator_transcript };
        // RESET the transcript
        self.handshake_hashers[role_id] = HandshakeTranscript::new(&self.ad_context);
        Ok(encoded)
    }

    /// Signs and verifies packets
    pub fn verify_signature(&self, payload: &[u8], signature: &[u8]) -> Result<(), String> {
        let sig = Signature::from_bytes(signature.try_into().map_err(|_| "Invalid signature length".to_string())?);
        self.peer_verifying_key.verify(payload, &sig).map_err(|e| e.to_string())
    }

    fn derive_hs_cipher(&self, shared: &[u8], initiator_nonce: &[u8], responder_nonce: &[u8]) -> Result<XChaCha20Poly1305, String> {
        let mut salt = Vec::new();
        salt.extend_from_slice(initiator_nonce);
        salt.extend_from_slice(responder_nonce);
        let hk = Hkdf::<Sha256>::new(Some(&salt), shared);
        let mut hs_key = [0u8; SHARED_KEY_SIZE];
        hk.expand(b"SAWL_HS_AUTH", &mut hs_key).map_err(|_| "HKDF Error")?;
        let cipher = XChaCha20Poly1305::new_from_slice(&hs_key).map_err(|e| e.to_string());
        hs_key.zeroize();
        cipher
    }

    /// Processes any incoming raw buffer. 
    /// Returns Ok(Some(plaintext)) if it was a data packet.
    /// Returns Ok(None) if it was a handshake packet (handled internally).
    pub fn process_incoming(&mut self, raw_data: &[u8]) -> Result<ProcessResult, String> {
        let (packet, remaining) = postcard::take_from_bytes::<Packet>(raw_data)
            .map_err(|e| format!("Deserialization Error: {:?}", e))?;
        if !remaining.is_empty() {
            return Err(format!("Protocol Violation: {} trailing bytes detected", remaining.len()));
        }
        // let packet: Packet = from_bytes(raw_data).map_err(|e| e.to_string())?;
        match packet {
            Packet::HandshakeStep1 { initiator_public_key, initiator_nonce } => {
                let expected_role = Role::Responder;
                let role_id = get_role_id(&expected_role);
                let hs_id = 0;
                // preventing DoS by spamming handshakes
                if let Some(last_handshake_attempt) = self.last_handshake_attempts[role_id][hs_id] {
                    let protocol = get_protocol_from_id(self.ad_context[0]);
                    if last_handshake_attempt.elapsed() < get_handshake_timeout(protocol,hs_id) {
                        return Err("DoS Protection: Handshake backoff active".into());
                    }
                }
                let now: Instant = Instant::now();
                self.last_handshake_attempts[role_id][hs_id] = Some(Instant::now());
                let current_state= std::mem::replace(&mut self.states[role_id], SessionState::Uninitialized);
                match current_state {
                    SessionState::Uninitialized => {},  // correctly expected HS1
                    _ => {
                        return Err(format!("Invalid packet {:?} for state {}", packet, current_state.to_string()));
                    }
                }
                self.handshake_hashers[role_id].update(raw_data); // now contains HS1 informations
                // mark handshake time stamp here to prevent hard computation for keys
                log::info!("Received Handshake Step 1 from {:?}", hex::encode(self.peer_mac));
                let mut responder_nonce = [0u8; NONCE_HS];
                unsafe { esp_fill_random(responder_nonce.as_mut_ptr() as *mut _, NONCE_HS); }
                let (responder_secret, responder_pub) = SecureSession::generate_handshake_keys();
                let peer_pub = p256::PublicKey::from_sec1_bytes(&initiator_public_key).map_err(|_| "Bad Peer Key")?;
                let shared = responder_secret.diffie_hellman(&peer_pub);
                let mut shared_bytes = [0u8; SHARED_KEY_SIZE];
                shared_bytes.copy_from_slice(shared.raw_secret_bytes().as_slice());
                let hs_cipher = self.derive_hs_cipher(shared.raw_secret_bytes().as_slice(), &initiator_nonce, &responder_nonce)?;
                let h1_initiator_hash = self.handshake_hashers[role_id].clone().finalize(Role::Initiator as u8);
                // reset the hasher to start
                self.handshake_hashers[role_id] = HandshakeTranscript::new(&self.ad_context);
                self.handshake_hashers[role_id].update(&h1_initiator_hash);
                self.handshake_hashers[role_id].update(&responder_pub);
                self.handshake_hashers[role_id].update(&responder_nonce);
                let h2_responder_transcript = self.handshake_hashers[role_id].clone().finalize(Role::Responder as u8);
                let (ciphertext, tag) = self.encrypt_auth_payload(&hs_cipher,&h2_responder_transcript, &initiator_nonce, &responder_nonce,expected_role)?;
                // Return the Step 2 packet to be sent back
                let resp = Packet::HandshakeStep2 { responder_public_key: responder_pub, responder_nonce,ciphertext,tag:tag };
                let encoded = to_allocvec(&resp).map_err(|e| e.to_string())?;
                // use as salt bytes n_I || n_R
                let mut salt_bytes = [0u8; 2*NONCE_HS];
                salt_bytes[0..NONCE_HS].copy_from_slice(&initiator_nonce);
                salt_bytes[NONCE_HS..2*NONCE_HS].copy_from_slice(&responder_nonce);
                let pending_session = SecureSession::new(shared_bytes, 
                    self.ad_context.clone(),
                    Some(&salt_bytes)
                )?;
                salt_bytes.zeroize();
                self.states[role_id] = SessionState::SentStep2 { hs_cipher, responder_nonce, initiator_nonce, pending_session, h2_responder_transcript  };
                // Use Zeroizing wrapper to ensure bytes are wiped when they go out of scope
                shared_bytes.zeroize();
                log::info!("Process incoming hs1 took {:?}", now.elapsed());
                Ok(ProcessResult::HandshakeResponse(encoded))
            }
            Packet::HandshakeStep2 { responder_public_key, responder_nonce, mut ciphertext, tag }  => {
                let expected_role = Role::Initiator;
                let role_id = get_role_id(&expected_role);
                let hs_id = 1;
                log::info!("Received Handshake Step 2 from {:?}", hex::encode(self.peer_mac));
                if let Some(last_handshake_attempt) = self.last_handshake_attempts[role_id][hs_id] {
                    let protocol = get_protocol_from_id(self.ad_context[0]);
                    if last_handshake_attempt.elapsed() < get_handshake_timeout(protocol,hs_id) {
                        return Err("DoS Protection: Handshake backoff active".into());
                    }
                }
                let now: Instant = Instant::now();
                self.last_handshake_attempts[role_id][hs_id] = Some(Instant::now());
                let secret;
                let initiator_nonce;
                let h1_initiator_transcript;
                let current_state= std::mem::replace(&mut self.states[role_id], SessionState::Uninitialized);
                match current_state{
                    SessionState::SentStep1 { initiator_secret: s, initiator_nonce: n, h1_initiator_transcript: h1 } => {
                        // correctly expected packet
                        secret = s;
                        initiator_nonce = n;
                        h1_initiator_transcript = h1;
                    }, 
                    _ => {
                        return Err(format!("Invalid packet {:?} for state {}", packet, current_state.to_string()));
                    }
                }
                let peer_pub = p256::PublicKey::from_sec1_bytes(&responder_public_key).map_err(|_| "Bad Peer Key")?;
                let shared = secret.diffie_hellman(&peer_pub);
                let mut shared_bytes = [0u8; SHARED_KEY_SIZE];
                shared_bytes.copy_from_slice(shared.raw_secret_bytes().as_slice());
                let hs_cipher = self.derive_hs_cipher(shared.raw_secret_bytes().as_slice(), &initiator_nonce, &responder_nonce)?;
                let (responder_chip_id, signature) = self.decrypt_auth_payload(&hs_cipher, &mut ciphertext, &tag, &initiator_nonce, &responder_nonce,Role::Responder)?;
                // verify using transcript based on HS1 packet and local hs2 data
                self.handshake_hashers[role_id].update(&h1_initiator_transcript);
                self.handshake_hashers[role_id].update(&responder_public_key);
                self.handshake_hashers[role_id].update(&responder_nonce);
                let h2_responder_transcript_expected = self.handshake_hashers[role_id].clone().finalize(Role::Responder as u8);  
                self.verify_signature(&h2_responder_transcript_expected, &signature)?;
                let local_pub_key  = secret.public_key().to_encoded_point(true);
                let mut local_pub_bytes = [0u8;PK_SIZE];
                local_pub_bytes[0..PK_SIZE].copy_from_slice(local_pub_key.as_bytes());
                // reset the hasher
                self.handshake_hashers[role_id] = HandshakeTranscript::new(&self.ad_context);
                self.handshake_hashers[role_id].update(&h2_responder_transcript_expected);
                let h3_responder_transcript = self.handshake_hashers[role_id].clone().finalize(Role::Initiator as u8);
                let (step3_ciphertext, step3_tag) = self.encrypt_auth_payload(&hs_cipher,&h3_responder_transcript, &initiator_nonce, &responder_nonce,Role::Initiator)?;
                // use as salt bytes n_I || n_R
                let mut salt_bytes = [0u8; 2*NONCE_HS];
                salt_bytes[0..NONCE_HS].copy_from_slice(&initiator_nonce);
                salt_bytes[NONCE_HS..2*NONCE_HS].copy_from_slice(&responder_nonce);
                let mut session = SecureSession::new(
                    shared_bytes, 
                    self.ad_context.clone(),
                    Some(&salt_bytes),
                )?;
                shared_bytes.zeroize();
                let resp = Packet::HandshakeStep3 { ciphertext: step3_ciphertext, tag: step3_tag };
                let encoded = to_allocvec(&resp).map_err(|e| e.to_string())?;
                self.handshake_hashers[role_id] = HandshakeTranscript::new(&self.ad_context);
                self.handshake_hashers[role_id].update(&h3_responder_transcript);
                self.handshake_hashers[role_id].update(&encoded);
                let final_transcript = self.handshake_hashers[role_id].clone().finalize(Role::Initiator as u8);
                session.finalize_session(final_transcript,self.local_chip_id, responder_chip_id, Role::Initiator);
                self.states[role_id] = SessionState::SentStep3{ hs_cipher, pending_session: session, responder_nonce, initiator_nonce, final_transcript };
                let encoded = to_allocvec(&resp).map_err(|e| e.to_string())?;
                log::info!("Process incoming hs2 took {:?}", now.elapsed());
                Ok(ProcessResult::HandshakeResponse(encoded))
            }
            Packet::HandshakeStep3 { mut ciphertext, tag } => {
                let expected_role = Role::Responder;
                let role_id = get_role_id(&expected_role);
                let hs_id = 2;
                if let Some(last_handshake_attempt) = self.last_handshake_attempts[role_id][hs_id] {
                    let protocol = get_protocol_from_id(self.ad_context[0]);
                    if last_handshake_attempt.elapsed() < get_handshake_timeout(protocol,hs_id) {
                        return Err("DoS Protection: Handshake backoff active".into());
                    }
                }
                let now: Instant = Instant::now();
                self.last_handshake_attempts[role_id][hs_id] = Some(Instant::now());
                let hs_cipher;
                let mut pending_session;
                let initiator_nonce;
                let responder_nonce;
                let h2_responder_transcript;
                let current_state= std::mem::replace(&mut self.states[role_id], SessionState::Uninitialized);
                match current_state{
                    SessionState::SentStep2 { hs_cipher:h, pending_session:s, responder_nonce:ln, initiator_nonce:pn, h2_responder_transcript: h2 } => {
                        hs_cipher = h;
                        pending_session = s;
                        responder_nonce = ln;
                        initiator_nonce = pn;    
                        h2_responder_transcript = h2;
                    },
                    _ => {
                        return Err(format!("Invalid packet {:?} for state {}", packet, current_state.to_string()));
                    }
                }
                log::info!("Received Handshake Step 3 from {:?}", hex::encode(self.peer_mac));
                let (peer_chip_id,signature_bytes ) =  self.decrypt_auth_payload(&hs_cipher, &mut ciphertext, &tag, &initiator_nonce,&responder_nonce,Role::Initiator).map_err(|_| "Step 3 Decryption Failed: Potential MitM or Corrupt Packet")?;
                self.handshake_hashers[role_id] = HandshakeTranscript::new(&self.ad_context);
                self.handshake_hashers[role_id].update(&h2_responder_transcript);
                let h3_responder_transcript = self.handshake_hashers[role_id].clone().finalize(Role::Initiator as u8);
                // verify signarure based on HS1,HS2 produced by the initiator
                self.verify_signature(&h3_responder_transcript, &signature_bytes)?;
                self.handshake_hashers[role_id] = HandshakeTranscript::new(&self.ad_context);
                self.handshake_hashers[role_id].update(&h3_responder_transcript);
                self.handshake_hashers[role_id].update(&raw_data);
                let final_transcript = self.handshake_hashers[role_id].clone().finalize(Role::Initiator as u8);
                pending_session.finalize_session(final_transcript,peer_chip_id, self.local_chip_id, Role::Responder);
                self.states[role_id] = SessionState::Established(pending_session);
                self.mark_activity(role_id);
                let mut ack_payload = [0u8; SHA256_SIZE];
                ack_payload[0..SHA256_SIZE].copy_from_slice(&final_transcript); // Simple constant
                let mut ack_nonce = [0u8; NONCE_DATA];
                // read the rightmost portion of nonces to ensure that TRNG warmedup
                let start_idx = NONCE_HS-(NONCE_DATA/2);
                ack_nonce[0..(NONCE_DATA/2)].copy_from_slice(&initiator_nonce[start_idx..NONCE_HS]);
                ack_nonce[(NONCE_DATA/2)..NONCE_DATA].copy_from_slice(&responder_nonce[start_idx..NONCE_HS]);
                let ack_tag = hs_cipher.encrypt_in_place_detached(
                    XNonce::from_slice(&ack_nonce), 
                    &[], 
                    &mut ack_payload
                ).map_err(|_| "Handshake Encryption Failed".to_string())?;
                let hs_ack = Packet::HandshakeACK { ciphertext: ack_payload, tag: ack_tag.into() };
                let ack_encoded = to_allocvec(&hs_ack).map_err(|e| e.to_string())?;
                log::info!("Process incoming hs3 took {:?}", now.elapsed());
                Ok(ProcessResult::HandshakeResponse(ack_encoded))
            }
            Packet::HandshakeACK { mut ciphertext, tag } => {
                let expected_role = Role::Initiator;
                let role_id = get_role_id(&expected_role);
                let hs_id = 3;
                if let Some(last_handshake_attempt) = self.last_handshake_attempts[role_id][hs_id] {
                    let protocol = get_protocol_from_id(self.ad_context[0]);
                    if last_handshake_attempt.elapsed() < get_handshake_timeout(protocol,hs_id) {
                        return Err("DoS Protection: Handshake backoff active".into());
                    }
                }
                let now: Instant = Instant::now();
                self.last_handshake_attempts[role_id][hs_id] = Some(Instant::now());
                let current_state= std::mem::replace(&mut self.states[role_id], SessionState::Uninitialized);
                match current_state{
                    SessionState::SentStep3 { hs_cipher, pending_session, responder_nonce, initiator_nonce, final_transcript } => {
                        let mut ack_nonce = [0u8; NONCE_DATA];
                        // read the rightmost portion of nonces to ensure that TRNG warmedup
                        let start_idx = NONCE_HS-(NONCE_DATA/2);
                        ack_nonce[0..(NONCE_DATA/2)].copy_from_slice(&initiator_nonce[start_idx..NONCE_HS]);
                        ack_nonce[(NONCE_DATA/2)..NONCE_DATA].copy_from_slice(&responder_nonce[start_idx..NONCE_HS]);
                        hs_cipher.decrypt_in_place_detached(
                            XNonce::from_slice(&ack_nonce), 
                            &[], 
                            &mut ciphertext, 
                            Tag::from_slice(&tag)
                        ).map_err(|_| "Handshake Decryption Failed: Identity could not be verified".to_string())?;
                        if ciphertext != final_transcript{
                            return Err(format!("Invalid ciphertext in ACK {:?}",ciphertext));
                        }
                        log::info!("Received correctly ACK");
                        self.states[role_id] = SessionState::Established(pending_session);
                    },
                    _ => {
                        return Err(format!("Invalid packet for state {}",current_state.to_string()));
                    }
                }
                let mut packets_to_send = Vec::new();
                while let Some(plaintext) = self.pending_buffer_send.pop_front() {
                    packets_to_send.push(plaintext);
                }
                log::info!("Process incoming hs4 took {:?}", now.elapsed());
                Ok(ProcessResult::HandshakeComplete { packets_buffer: packets_to_send })
            }
            Packet::SecureData { nonce, mut ciphertext, tag } => {
                let expected_role = Role::Responder;
                let role_id = get_role_id(&expected_role);
                let current_state= std::mem::replace(&mut self.states[role_id], SessionState::Uninitialized);
                match current_state{
                    // the SessionState::SentStep2 logic was needed only with the 3wh, 
                    // with 4wh the initiator starts to send only after it receives the hs4, 
                    // so the Responder is in SessionState::Established
                    SessionState::Established(mut secure_session) => {
                        log::info!("Received Secure Data from {:?}", self.peer_mac);
                        match secure_session.decrypt(&mut ciphertext, &nonce, &tag){
                            Ok(plaintext) => {
                                log::info!("Decrypted {} bytes from {:?}", plaintext.len(), self.peer_mac);
                                self.mark_activity(role_id);
                                self.states[role_id] = SessionState::Established(secure_session);
                                Ok(ProcessResult::Data(plaintext))
                            },
                            Err(err_struct) => {
                                match err_struct.error_code{
                                    CustomErrorCode::KeyExpired => {
                                        // reset session
                                        self.reset_session(role_id);
                                        return Ok(ProcessResult::Data(err_struct.error_payload.unwrap()))
                                    },
                                    _ => {
                                        return Err(format!("{}",err_struct.err_msg));
                                    }
                                }
                            },
                        }
                    },
                    _ => {
                        return Err(format!("Invalid packet for state {}",current_state.to_string()));
                    }
                }
            }
        }
    }

    /// Encrypts plaintext into a Packet::SecureData buffer
    pub fn seal(&mut self, plaintext: &[u8]) -> Result<Option<Vec<u8>>, CustomErrorStruct>  {
        let expected_role = Role::Initiator;
        let role_id = get_role_id(&expected_role);
        let current_state: SessionState = std::mem::replace(&mut self.states[role_id], SessionState::Uninitialized);
        match current_state{
            SessionState::Established(mut secure_session) => {
                let mut buffer = plaintext.to_vec();
                let mut rcv_nonce = [0u8; NONCE_DATA];
                let mut rcv_ciphertext = Vec::new();
                let mut rcv_tag = [0u8; TAG_SIZE];
                match secure_session.encrypt(&mut buffer){
                    Ok((nonce, ciphertext,tag)) => {
                        rcv_nonce.copy_from_slice(&nonce);
                        rcv_ciphertext.extend_from_slice(&ciphertext);
                        rcv_tag.copy_from_slice(&tag);
                    },
                    Err(err_data) => {
                        match err_data.error_code{
                            CustomErrorCode::KeyExpired => {
                                // reset session ids,state and buffers
                                self.reset_session(role_id);
                                secure_session.zeroize();
                                // cache current plaintext in the new buffer after the reset
                                self.pending_buffer_send.push_back(plaintext.to_vec());
                                return Err(CustomErrorStruct { error_code: CustomErrorCode::SessionUninitialized, err_msg: "Key expired, so session is reset".to_string(), error_payload: None });
                            },
                            _ => {
                                // simply return error
                                self.states[role_id] = SessionState::Established(secure_session);
                                return Err(err_data);
                            }
                        }
                    },
                }
                self.states[role_id] = SessionState::Established(secure_session);

                let packet = Packet::SecureData { nonce:rcv_nonce, ciphertext:rcv_ciphertext, tag:rcv_tag };
                self.mark_activity(role_id);
                return Ok(Some(to_allocvec(&packet).map_err(|e| CustomErrorStruct { error_code: CustomErrorCode::EncryptionFailed, err_msg: e.to_string(), error_payload: None })?))
            },
            _ => {
                // current_state is not Established
                while self.pending_buffer_send.len() >= self.max_buffer_capacity { // Arbitrary limit to prevent unbounded growth
                    if self.init_retries == 1 {
                        return Err(CustomErrorStruct { error_code: CustomErrorCode::ResponderUnavailable, err_msg: "The sending buffer has saturated in the 1st attempt of initiatrion. Consider adjusting sending rate or timeouts.".to_string(), error_payload: None });
                    }
                    self.pending_buffer_send.pop_front();  // remove older
                }
                self.pending_buffer_send.push_back(plaintext.to_vec());
                match current_state{
                    SessionState::Uninitialized => {
                        if self.init_retries == MAX_INIT_RETRIES{
                            return Err(CustomErrorStruct { error_code: CustomErrorCode::ResponderUnavailable, err_msg: "MAX_INIT_RETRIES reached".to_string(), error_payload: None });
                        }
                        self.init_retries+=1;
                    },
                    _ =>{}
                }
            }
        }
        // update the current state
        match current_state{
            SessionState::Uninitialized => {
                self.states[role_id] = SessionState::Uninitialized;
                return Err(CustomErrorStruct { error_code: CustomErrorCode::SessionUninitialized, err_msg: "Session not established".to_string(), error_payload: None }  )
            },
            SessionState::SentStep1 { initiator_secret: secret, initiator_nonce: local_nonce, h1_initiator_transcript } => {
                self.states[role_id] = SessionState::SentStep1 { initiator_secret: secret, initiator_nonce: local_nonce, h1_initiator_transcript };
            },
            SessionState::SentStep2 { hs_cipher, pending_session, responder_nonce: local_nonce, initiator_nonce: peer_nonce, h2_responder_transcript } => {
                self.states[role_id] = SessionState::SentStep2 { hs_cipher, pending_session, responder_nonce: local_nonce, initiator_nonce: peer_nonce, h2_responder_transcript }
            },
            SessionState::Established(secure_session) => {
                self.states[role_id] = SessionState::Established(secure_session)
            }
            SessionState::SentStep3 { hs_cipher, pending_session, responder_nonce, initiator_nonce, final_transcript } => {
                self.states[role_id] = SessionState::SentStep3 { hs_cipher, pending_session, responder_nonce, initiator_nonce, final_transcript }
            },
        }
        Ok(None)
    }

}