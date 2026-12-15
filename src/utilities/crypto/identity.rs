use ed25519_dalek::{SigningKey, VerifyingKey};
use esp_idf_svc::nvs::*;
use esp_idf_sys::esp_fill_random;
use sha2::{Digest, Sha256};
use zeroize::Zeroize;
use crate::utilities::crypto::crypto::{CHIP_ID_SIZE, MAC_SIZE};

pub const IDENTITY_KEY_SIZE: usize = 32;
pub struct IdentityManager {
    // Change the generic from EspDefaultNvsPartition to NvsDefault
    nvs: EspNvs<NvsDefault>, 
}

impl IdentityManager {
    /// Takes the partition by value and initializes the NVS namespace
    pub fn new(partition: EspDefaultNvsPartition) -> Result<Self, String>  {
        // EspNvs::new returns EspNvs<NvsDefault> when passed an EspDefaultNvsPartition
        let nvs = EspNvs::new(partition, "identity", true).map_err(|_| "Failed to initialize NVS: Ensure partition is not already taken".to_string())?;
            
        Ok(Self { nvs })
    }


    pub fn get_chip_id(&mut self) -> Result<[u8; CHIP_ID_SIZE], String> {
        let mut mac = [0u8; MAC_SIZE];
        unsafe { esp_idf_sys::esp_efuse_mac_get_default(mac.as_mut_ptr()); }
        let salt = self.get_or_create_salt()?;
        let mut hasher = Sha256::new();
        hasher.update(mac);
        hasher.update(salt);
        
        let result = hasher.finalize();
        let mut id = [0u8; CHIP_ID_SIZE];
        id.copy_from_slice(&result);
        
        Ok(id)
    }

    fn get_or_create_salt(&mut self) -> Result<[u8; 32], String> {
        let mut salt = [0u8; 32];
        
        match self.nvs.get_raw("id_salt", &mut salt) {
            Ok(Some(_)) => Ok(salt),
            _ => {
                log::info!("Generating new hardware identity salt...");
                // Generate 256 bits of entropy using ESP32 Hardware TRNG
                unsafe {
                    esp_fill_random(
                        salt.as_mut_ptr() as *mut core::ffi::c_void, 
                        32
                    );
                }
                
                self.nvs.set_raw("id_salt", &salt)
                    .map_err(|e| format!("NVS Salt Write Failure: {:?}", e))?;
                
                Ok(salt)
            }
        }
    }

    pub fn get_my_private(&mut self) -> Result<SigningKey, String>  {
        let mut key = [0u8; IDENTITY_KEY_SIZE];
        // Note: get_raw returns Result<Option<usize>> in recent versions
        match self.nvs.get_raw("priv_id", &mut key) {
            Ok(Some(_)) => {},
            _ => {
                // Generate using Hardware TRNG
                unsafe { esp_fill_random(key.as_mut_ptr() as *mut core::ffi::c_void, IDENTITY_KEY_SIZE); }
                self.nvs.set_raw("priv_id", &key).map_err(|_| "Failed to save key to NVS".to_string())?;
            }
        }
        let signing_key = SigningKey::from_bytes(&key);
        key.zeroize();
        Ok(signing_key)
    }

    pub fn get_peer_public(&mut self,mac_addr: [u8; MAC_SIZE]) -> Result<VerifyingKey, String>  {
        let name = Self::get_nvs_name(mac_addr);
        let mut key = [0u8; IDENTITY_KEY_SIZE];
        // Fail closed: a missing entry must NOT fall through as an all-zero key
        match self.nvs.get_raw(&name, &mut key) {
            Ok(Some(data)) if data.len() == IDENTITY_KEY_SIZE => {}
            Ok(_) => {
                return Err(format!(
                    "Peer public key for {} not found in NVS (key '{}'). Did you provision it?",
                    hex::encode(mac_addr), name
                ))
            }
            Err(e) => return Err(format!("NVS read error for '{}': {:?}", name, e)),
        }
        let verifying_key = VerifyingKey::from_bytes(&key).map_err(|e| e.to_string())?;
        if verifying_key.is_weak() {
            return Err(format!("Rejected weak (small-order) public key for {}", hex::encode(mac_addr)));
        }
        Ok(verifying_key)
    }

    pub fn store_peer_public_key(&mut self,mac_addr: [u8; MAC_SIZE], pub_key: [u8; IDENTITY_KEY_SIZE]) -> Result<(), String> {
        // We use set_raw to save the 32 bytes into the NVS
        // Validate before persisting: reject malformed or small-order keys
        let verifying_key = VerifyingKey::from_bytes(&pub_key).map_err(|e| format!("Invalid Ed25519 public key: {}", e))?;
        if verifying_key.is_weak() {
            return Err("Refusing to store a weak (small-order) public key".to_string());
        }
        let name = Self::get_nvs_name(mac_addr);
        self.nvs.set_raw(&name, &pub_key)
            .map_err(|_| "Failed to write peer key to NVS".to_string())?;
        log::info!("Stored public key for peer: {}", name);
        Ok(())
    }

    pub fn remove_peer_key(&mut self, name: &str) -> Result<bool, String> {
        match self.nvs.remove(name) {
            Ok(removed) => {
                log::info!("NVS entry '{}' removed successfully.", name);
                Ok(removed)
            }
            Err(e) => Err(format!("Failed to remove NVS entry '{}': {:?}", name, e)),
        }
    }

    pub fn print_provisioning_info(&mut self) -> Result<(), String> {
        let mut printed_flag = [0u8; 1];
        
        // Check if we have already printed the provisioning info
        match self.nvs.get_raw("prov_done", &mut printed_flag) {
            Ok(Some(_)) => {
                println!("Identity already printed once. Skipping console output.");
            }
            _ => {
                let my_pk = self.get_my_public_key()?;
                let chip_id = self.get_chip_id().map_err(|_|"Error while obtaining chipid".to_string())?;

                println!("\n****************************************************");
                println!("*           SAWL FACTORY PROVISIONING DATA         *");
                println!("****************************************************");
                println!("CHIP_ID: {:?}", chip_id);
                println!("PUBLIC_KEY_HEX_FORMAT: {:?}",hex::encode(my_pk));
                println!("****************************************************\n");
                self.nvs.set_raw("prov_done", &[1u8]).map_err(|_|"Error while setting value prov_done".to_string())?;
                log::info!("Provisioning flag set. Identity will not be printed again.");
            }
        }
        Ok(())
    }

    /// Helper to derive the public key from the stored private key
    pub fn get_my_public_key(&mut self) -> Result<VerifyingKey,String> {
        let signing_key = self.get_my_private().map_err(|_|"private long term identity key missing".to_string())?;
        Ok(signing_key.verifying_key())
    }

    /// NVS key under which the long-term public key of the peer `mac_addr` is stored.
    ///
    /// Format: `pk_<12 lowercase hex chars>` = exactly 15 characters, the NVS key limit.
    /// Any peer can be provisioned, no MAC list is hard-coded in the library.
    pub fn get_nvs_name(mac_addr: [u8; MAC_SIZE]) -> String {
        format!("pk_{}", hex::encode(mac_addr))
    }

    /// Removes the provisioned public key of a peer.
    pub fn remove_peer_public_key(&mut self, mac_addr: [u8; MAC_SIZE]) -> Result<bool, String> {
        let name = Self::get_nvs_name(mac_addr);
        self.remove_peer_key(&name)
    }
}
