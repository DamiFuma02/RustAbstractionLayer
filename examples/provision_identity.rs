//! SAWL provisioning, step 1: print this board's long-term identity.
//!
//! On first run the Ed25519 identity key and the chip-ID salt are generated with the
//! hardware TRNG and stored in the NVS namespace `identity`. Only PUBLIC data is printed.
//!
//! ```text
//! cargo run --release --example provision_identity
//! ```
//! Copy the printed `PUBLIC_KEY` and provision it on the other board with `provision_peer`.

use esp_idf_svc::nvs::EspDefaultNvsPartition;
use rust_abstraction_layer::utilities::crypto::identity::IdentityManager;

fn main() {
    let _ = esp_idf_sys::link_patches();
    esp_idf_svc::log::EspLogger::initialize_default();
    if let Err(e) = run() {
        log::error!("provisioning failed: {e}");
    }
    // Stay alive so the console can be read (no reboot loop)
    loop {
        std::thread::sleep(std::time::Duration::from_secs(1));
    }
}

fn run() -> Result<(), String> {
    let nvs = EspDefaultNvsPartition::take().map_err(|e| e.to_string())?;
    let mut identity = IdentityManager::new(nvs)?;
    let public_key = identity.get_my_public_key()?;
    let chip_id = identity.get_chip_id()?;

    let mut factory_mac = [0u8; 6];
    // SAFETY: the buffer is exactly the 6 bytes the API writes
    unsafe { esp_idf_sys::esp_efuse_mac_get_default(factory_mac.as_mut_ptr()) };

    println!("\n**************** SAWL IDENTITY ****************");
    println!("FACTORY_MAC : {}", hex::encode(factory_mac));
    println!("CHIP_ID     : {}", hex::encode(chip_id));
    println!("PUBLIC_KEY  : {}", hex::encode(public_key.to_bytes()));
    println!("***********************************************\n");
    Ok(())
}
