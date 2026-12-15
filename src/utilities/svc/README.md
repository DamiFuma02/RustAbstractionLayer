# README: Wireless Abstraction & Hybrid Security Dispatcher

## 1. Overview
The **Wireless Driver Abstraction Layer (WDAL)** has been upgraded to a multi-threaded execution model. Each wireless protocol (ESP-NOW, LoRa, Wi-Fi HaLow) operates in its own dedicated thread (FreeRTOS Task), allowing for concurrent, non-blocking communication across multiple physical media. 

The system enforces a **Hybrid Security Policy**: a single protocol thread can simultaneously manage secure sessions (via SAWL) and insecure legacy/discovery links, depending on the peer's identity.

---

## 2. Multi-Threaded Dispatcher Architecture

The system spawns one thread per protocol that has at least one configured peer. Each thread maintains its own local state to ensure isolation and real-time performance.

### 2.1 Thread-Local State
Each dispatcher thread owns:
1.  **Wireless Driver:** A protocol-specific implementation of the `WirelessDriver` trait.
2.  **Security Map:** `HashMap<[u8; 6], SecureManager>`. 
    *   If a MAC is present: The link is **Secure** (or undergoing a handshake).
    *   If a MAC is absent: The link is **Insecure** (Plaintext).

### 2.2 Multi-Protocol Peer Support
A single physical ECU (identified by its 6-byte MAC) can be registered in multiple protocol threads. This allows for **Redundant Telemetry** (e.g., sending critical battery data over both ESP-NOW and LoRa simultaneously).

---


## 3. Protocol-Specific Framing & Encapsulation

To maintain privacy and minimize metadata leakage, the framing logic varies based on the underlying hardware capabilities.

### 3.1 ESP-NOW (Native Addressing)
ESP-NOW utilizes the WiFi stack's native L2 headers. 
*   The Payload contains also an additional logical header: `[ PacketType: (1B) | Payload]`.

### 3.2 LoRa (Software-Defined Addressing)
Since LoRa hardware provides no addressing, the WDAL implements a logical framing layer.
*  `[PacketType: (1B) | DestMAC (6B) | SrcMAC (6B) | Payload]`
    *   *Routing:* Explicit MACs allow the software to filter packets on the shared medium.

### 3.3 Wi-Fi HaLow (Nested Encapsulation)
HaLow requires an 8-byte SPI Adaptation Layer (AL) header and a 24-byte WiFi MAC header (with `SrcMAC` and `DestMAC`).
The WiFi Header contains the source and destination **MACs** in the clear.
*   The Payload contains also an additional logical header: `[ PacketType: (1B) | Payload]`.

### 3.4 Security against active attackers


*   **Secure $\rightarrow$ Insecure/Handshake:** If an attacker modifies the `PacketType` byte of a secure packet, the dispatcher will attempt to parse the encrypted ciphertext as a plaintext MAC address or a Handshake structure. This will result in an invalid MAC lookup or a `Postcard` deserialization error, causing the packet to be dropped before reaching the application.
*   **Insecure $\rightarrow$ Secure:** If an attacker marks a plaintext packet as "Secure," the dispatcher will attempt to check if session exists on the associated MAC. If it does not exist it is discarded, otherwise the XChaCha20-Poly1305 decryption will fail due to an invalid Authentication Tag, ensuring integrity.


---

## 4. Dispatcher Operations

### 4.1 Sending Data (`send_wireless_data`)
When the application requests a transmission, the Dispatcher performs a lookup:

1.  **Lookup MAC in Map:**
    *   **Found:** The `SecureManager` attempts to `seal` the data.
        *   *Session Active:* Encrypted packet is sent.
        *   *Handshake Pending:* Data is added to a `pending_buffer`.
        *   *Session Expired:* A handshake is initiated, and data is buffered.
    *   **Not Found:** The data is passed directly to the driver's `send_raw_bytes` method as plaintext.

### 4.2 Receiving Data (`receive_wireless_data`)
When a packet arrives, the Dispatcher identifies the source:

1.  **Identify Source MAC:**
    *   **MAC in Map:** The packet is treated as a cryptographic frame.
        *   *Data Frame:* Decrypted and returned to the application as plaintext.
        *   *Handshake Frame:* Processed internally (Response/Complete). The application sees nothing.
        *   *Flush Mechanism:* Upon handshake completion, any buffered outgoing data is automatically encrypted and sent.
    *   **MAC NOT in Map:** The packet is treated as plaintext and returned directly to the application.

---

## 5. Technical Specifications

| Feature | **ESP-NOW** | **Wi-Fi HaLow** | **LoRa** |
| :--- | :--- | :--- | :--- |
| **Bandwidth** | 20/40 MHz | 1/2/4/8 MHz | 125/250/500 kHz |
| **Max Bitrate** | ~4 Mbps | ~15 Mbps | ~50 kbps |
| **Max MTU** | 250 Bytes | 1500 Bytes | 255 Bytes |
| **Range** | ~200m | ~1km | ~5km+ |
| **Interface** | Internal Modem | SPI3 (Shared) | SPI3 (Shared) |

---

## 6. Resource Management & Hardware Sharing

### 6.1 SPI Bus Arbitration
External radios (LoRa/HaLow) share **SPI3** with high-speed automotive sensors (e.g., Steering/Suspension ADCs). 
*   **Concurrency:** Managed via `Arc<SpiDriver>`. The `SpiDeviceDriver` ensures that wireless transmissions do not corrupt sensor readings through internal mutex locking.
*   **Safety:** The `SpiDeviceDriver` ensures that a LoRa transmission in Thread A does not corrupt a HaLow register read in Thread B through internal mutex locking.

### 6.2 Memory & Buffering

*   **Continuity Buffering:** The `SecureManager` maintains a `pending_buffer` to store application data generated during the "Handshake Window."
*   **Capping Policy:** To prevent heap exhaustion (OOM) during sustained interference or DoS attacks, the buffer is strictly capped at **50 packets**. 
*   **Eviction:** The buffer follows a **First-In-First-Out (FIFO)** eviction policy; when the cap is reached, the oldest telemetry data is dropped to ensure the most recent vehicle state is prioritized once the session is established.


### 6.3 Inter-Thread Communication (ITC)
The Main program communicates with protocol threads using `std::sync::mpsc` channels.
*   **Downstream:** `Sender<([u8;6],Vec<u8>)>` allows Main to dispatch data to specific protocols.
*   **Upstream:** `Receiver<([u8;6],Vec<u8>)>` allows threads to feed decrypted data back to the central application logic.


---


## 7. Conclusion

The WDAL architecture provides a robust, multi-threaded framework for automotive communication. 
By combining **Native Addressing** (ESP-NOW) with **Software-Defined Masking** (LoRa/HaLow), the system achieves a high degree of privacy and security without sacrificing the flexibility required for hybrid automotive IoT environments.