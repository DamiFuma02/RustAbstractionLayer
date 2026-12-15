//! SAWL provisioning, step 2: store the peer's public key (trust anchor) in NVS.
//!
//! Values are taken at build time from environment variables, so no secret or key ever
//! has to be edited into the sources:
//!
//! ```text
//! # on the ECU_1 board: trust ECU_2
//! PEER_MAC=02:ec:00:00:00:02 PEER_PUBKEY=<ECU_2 PUBLIC_KEY hex> \
//!     cargo run --release --example provision_peer
//! # on the ECU_2 board: trust ECU_1
//! PEER_MAC=02:ec:00:00:00:01 PEER_PUBKEY=<ECU_1 PUBLIC_KEY hex> \
//!     cargo run --release --example provision_peer
//! ```
//! `PEER_MAC` is the MAC the peer uses on the link (the one configured in the bins/examples),
//! the key is stored under the NVS entry `pk_<mac hex>`.

use esp_idf_svc::nvs::EspDefaultNvsPartition;
use rust_abstraction_layer::utilities::crypto::identity::{IdentityManager, IDENTITY_KEY_SIZE};

const PEER_MAC: Option<&str> = option_env!("PEER_MAC");
const PEER_PUBKEY: Option<&str> = option_env!("PEER_PUBKEY");

fn main() {
    let _ = esp_idf_sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();
    match run() {
        Ok(()) => println!("SUCCESS: peer provisioned. You can now flash ecu_1 / ecu_2."),
        Err(e) => log::error!("provisioning failed: {e}"),
    }
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

fn run() -> Result<(), String> {
    let mac = parse_mac(PEER_MAC.ok_or("build with PEER_MAC=aa:bb:cc:dd:ee:ff")?)?;
    let key_hex = PEER_PUBKEY.ok_or("build with PEER_PUBKEY=<64 hex chars>")?.trim();
    let mut key = [0u8; IDENTITY_KEY_SIZE];
    hex::decode_to_slice(key_hex, &mut key).map_err(|e| format!("PEER_PUBKEY: {e}"))?;

    let nvs = EspDefaultNvsPartition::take().map_err(|e| e.to_string())?;
    let mut identity = IdentityManager::new(nvs)?;
    // Validates the key (rejects malformed / small-order keys) before writing it
    identity.store_peer_public_key(mac, key)?;

    // Read back through the same path the dispatcher uses
    let stored = identity.get_peer_public(mac)?;
    if stored.to_bytes() != key {
        return Err("read-back mismatch".into());
    }
    println!(
        "Peer {} -> NVS key '{}' = {}",
        hex::encode(mac),
        IdentityManager::get_nvs_name(mac),
        key_hex
    );
    Ok(())
}

fn parse_mac(text: &str) -> Result<[u8; 6], String> {
    let parts: Vec<&str> = text.trim().split([':', '-']).collect();
    if parts.len() != 6 {
        return Err(format!("PEER_MAC '{text}' must have 6 octets"));
    }
    let mut mac = [0u8; 6];
    for (byte, part) in mac.iter_mut().zip(parts) {
        *byte = u8::from_str_radix(part, 16).map_err(|_| format!("PEER_MAC: bad octet '{part}'"))?;
    }
    Ok(mac)
}
