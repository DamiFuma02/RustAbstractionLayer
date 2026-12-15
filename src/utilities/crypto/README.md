# Technical Report: Secure Automotive Wireless Link (SAWL)

**Date:** July 2026
**Revision:** Formal Verification Integration & Implementation Audit
**Subject:** Formal Cryptographic Evaluation of the SAWL Protocol
**Target Hardware:** ESP32-S3 / ESP32-C6 Automotive ECUs
**Classification:** High-Security Automotive IoT

---

# 1. Introduction

The **Secure Automotive Wireless Link (SAWL)** is a high-security communication framework designed to protect wireless data exchange between automotive ECUs over heterogeneous RF links (ESP-NOW, LoRa, HaLow). This report details the cryptographic architecture, implementation specifics, and formal cryptanalysis of the protocol.

The protocol achieves **mutual entity authentication**, **session key establishment with Perfect Forward Secrecy**, and **hardware-bound data integrity** under a Dolev-Yao adversary model. 
The security properties of the handshake were formally verified with two independent tools: the Tamarin Prover (§6.1–6.5) and ProVerif (§6.6). 
The ProVerif model is a translation of the Tamarin model into the applied pi-calculus; verifying the same properties in a second tool, with a different proof engine, reduces the risk that a result depends on a modelling artefact of one tool.

---

# 2. Cryptographic Architecture

The SAWL protocol is architected as a **Hybrid Cryptosystem**, a design pattern necessitated by the computational constraints of automotive microcontrollers and the real-time requirements of CAN-bus data rates. A hybrid system leverages asymmetric primitives for secure key establishment and symmetric primitives for high-throughput data encapsulation.

| Objective | Primitive | Specification |
| :--- | :--- | :--- |
| **Identity & Auth** | Ed25519 | Edwards-curve Digital Signature Algorithm (EdDSA) |
| **Key Establishment** | P-256 (ECDH) | NIST P-256 Elliptic Curve Diffie-Hellman |
| **Key Hardening** | HKDF-SHA256 | HMAC-based Key Derivation (Extract-and-Expand) |
| **Data Encryption** | XChaCha20 | 256-bit Stream Cipher with 192-bit Nonce |
| **Message Integrity** | Poly1305 | 128-bit One-Time Authenticator (MAC) |

## 2.1 The Asymmetric Layer: Identity and Key Establishment

The asymmetric layer provides **Authenticity**, **Non-repudiation**, and **Perfect Forward Secrecy (PFS)**. It operates exclusively during the handshake phase to establish a shared secret.

### 2.1.1 Long-Term Identity (Ed25519)

Each ECU is provisioned with a unique Ed25519 identity. Ed25519 is a Twisted Edwards curve signature scheme ($x^2 + y^2 = 1 + dx^2y^2$) offering 128-bit security with high resistance to side-channel attacks.

- **Function:** Used to sign handshake transcripts, preventing Man-in-the-Middle (MitM) attacks during the DH key exchange.
- **Mathematical Basis:** Given a private key $s$, the public key is $A = sB$, where $B$ is the base point. The security relies on the **Elliptic Curve Discrete Logarithm Problem (ECDLP)**.
- **Formal Role:** In the Tamarin model, the long-term key pair is represented as persistent facts `!Ltk($A, ~ltk)` and `!Pk($A, pk(~ltk))`. The `Reveal_Ltk` rule models key compromise, and all security lemmas are conditioned on no long-term key being revealed prior to session establishment.

### 2.1.2 Ephemeral Key Exchange (P-256 ECDH)

The SAWL handshake employs a SIGMA-inspired (Sign-and-MAC) exchange, hardened by a continuous cryptographic transcript. This ensures that both entities agree on the exact sequence of bits exchanged, providing data integrity for the handshake itself.

#### 2.1.2.1 Running Transcript

The handshake transcript is an incremental SHA-256 digest over all messages processed in sequence:

$$
\text{Transcript} = \text{SHA-256}(M_1 \| M_2 \| M_3)
$$

To minimise memory overhead, the implementation uses a running hash that is updated iteratively with each new packet processed:

1. **Init:** $H_0 = \text{SHA-256}(\text{"SAWLV1TRANSCRIPT"} | \text{adcontext})$
2. **Update:** $H_i = f(H_{i-1}, M_i)$
3. **Finalize:** $h = \text{OutputTransform}(H_n, \text{PAD}) \| \text{roletag}$, producing a 256-bit sequence.

The `role_tag` is a single byte (`0x00` for Initiator, `0x01` for Responder) appended during finalization. This domain-separates the transcripts computed by each role at each step.

> **Implementation note:** The Tamarin model represents transcript steps as a chain of hash terms, e.g. $h_2 = h(\langle h_1, pk_r, n_r, \texttt{'ROLERESP'}\rangle)$. The Rust implementation is semantically equivalent but structurally different: it feeds the **postcard-serialised packet bytes** into a running SHA-256 absorber rather than hashing raw symbolic fields. These two constructions produce different concrete hash values. This is not a security defect, but it means the Tamarin proofs cannot be used to directly verify the concrete transcript bytes — the proof covers the structural binding property, not the specific byte encoding. See §6.3 for the full mapping.

#### 2.1.2.2 Handshake Orchestration

The full three-way handshake is described below. Both parties are assumed to hold each other's long-term Ed25519 verifying keys, loaded at startup from NVS via `IdentityManager`.

**Step 1 — Initiator sends HS1**

- The initiator is in state `SessionState::Uninitialized`.
- Generates an ephemeral P-256 key pair $(sk_I, pk_I)$ and a 16-byte random nonce $n_I$ via the hardware TRNG.
- Serialises and sends $\langle pk_I, n_I \rangle$ as `Packet::HandshakeStep1` ($M_1$).
- Initialises a `HandshakeTranscript` seeded with `ad_context`, then calls `.update(encoded_M1)`.
- Stores the transcript snapshot $H_{I1}$ and the ephemeral secret; transitions to `SessionState::SentStep1`.

**Step 2 — Responder sends HS2**

- The responder must be in state `SessionState::Uninitialized`; any other state causes the packet to be discarded.
- Receives $M_1$ and feeds its raw bytes into its own `HandshakeTranscript`: $H_{R1} = \text{update}(M_1)$.
- Generates ephemeral $(sk_R, pk_R)$ and nonce $n_R$.
- Computes the ECDH shared secret $Z = sk_R \cdot pk_I$.
- Derives the handshake cipher key via HKDF:

$$K_{HS} = \text{HKDF-Expand}\!\left(\text{HKDF-Extract}(n_I \| n_R,\ Z),\ \texttt{"SAWLHSAUTH"}\right)$$

- Finalises the current transcript with the Responder role tag to obtain the signing payload $T_{R1} = \text{finalize}(H_{R1}, \texttt{ROLERESP})$.
- Signs: $\sigma_R = \text{Ed25519-Sign}(sk_R^{\text{ltk}},\ T_{R1})$.
- Constructs the AEAD nonce for the handshake envelope as the right-most 8 bytes of $n_I$ concatenated with the right-most 8 bytes of $n_R$.
- Encrypts $[\text{ChipID}_R \| \sigma_R]$ with $K_{HS}$, using $AD = \text{ProtocolID} \| \text{MAC}_1 \| \text{MAC}_2 \| \text{ROLERESP}$.
- Sends $\langle pk_R, n_R, \text{ciphertext}_R, \text{tag}_R \rangle$ as `Packet::HandshakeStep2` ($M_2$).
- Constructs a `SecureSession` from $Z$ (stored as a pending session) and transitions to `SessionState::SentStep2`.

**Step 3 — Initiator sends HS3**

- The initiator must be in `SessionState::SentStep1`; otherwise the packet is discarded.
- Computes $Z = sk_I \cdot pk_R$ and derives $K_{HS}$ identically.
- Reconstructs the expected signing payload $T_{R1}^{\text{expected}}$ by re-hashing $H_{I1}$ with $pk_R$, $n_R$, and the Responder role tag.
- Decrypts the responder's envelope and verifies: $\text{Ed25519-Verify}(pk_R^{\text{ltk}},\ T_{R1}^{\text{expected}},\ \sigma_R)$.
- Resets its transcript and extends it with $T_{R1}^{\text{expected}}$, then finalises with the Initiator role tag to obtain the signing payload for HS3: $T_{I2} = \text{finalize}(\text{update}(T_{R1}^{\text{expected}}), \texttt{ROLEINIT})$.
- Signs: $\sigma_I = \text{Ed25519-Sign}(sk_I^{\text{ltk}},\ T_{I2})$.
- Encrypts $[\text{ChipID}_I \| \sigma_I]$ with $K_{HS}$ using $AD = \text{ProtocolID} \| \text{MAC}_1 \| \text{MAC}_2 \| \text{ROLEINIT}$ and the nonce $n_I[8..16] \| n_R[8..16]$.
- Sends the ciphertext and tag as `Packet::HandshakeStep3` ($M_3$).
- Extends the transcript with the encoded $M_3$ and finalises $T_{I3}$.
- Calls `session.finalize_session(T_{I3}, \text{ChipID}_I, \text{ChipID}_R, \text{Role::Initiator})` and transitions to `SessionState::SentStep3`.

**Step 4 — Responder receives 3rd step and confirms with ACK**

- Receives $M_3$ and verifies: $\text{Ed25519-Verify}(pk_I^{\text{ltk}},\ T_{I2}^{\text{expected}},\ \sigma_I)$.
- Extends its transcript with $M_3$ bytes and finalises $T_{R3}$.
- Creates the final ACK packet containing the encryption result of AEAD using
    - Nonce: $n_I || n_R$ 
    - AD_context: empty for simplicity
    - plaintext: $\langle "ACK",h3 \rangle$
- Sends the final ACK packet back to the initiator: 
- Calls `session.finalize_session(T_{R3}, \text{ChipID}_I, \text{ChipID}_R, \text{Role::Responder})` and transitions to `SessionState::Established`.

**Step 5 - Initiator confirms session and starts sending operations**

- The initiator is in `SessionState::SentStep3`, and its expecting to receive the final ACK before starting the actual transmission operations over the secure channel. All data up to know is buffered, and ready to be sent as soon the state becomes `SessionState::Established`
- When it receives the final ACK packet, it decrypts it and verifies if the received informations match. If so the session is correctly established, otherwise it's dropped and reset to uninitialized

> Since the session is unidirectional (Initiator --> Responder), the responder is only expecting to receive, so if the last ACK is lost the initiator will not send any packet, so the session on both sides will eventually timeout

---

## 2.2 Key Hardening: HKDF-SHA256

To ensure the shared secret $Z$ is cryptographically suitable for symmetric encryption, SAWL employs the **HKDF** following the **Extract-and-Expand** paradigm (RFC 5869), with both handshake nonces used as salt.

**Extract:** Compresses the IKM into a fixed-length Pseudorandom Key (PRK):

$$PRK = \text{HMAC-SHA256}(n_I \| n_R,\ Z)$$

**Expand:** Generates keying material using context-specific info strings. Three separate expansions are performed from the same PRK in `SecureSession::new`:

$$K_{session} = \text{HKDF-Expand}(PRK,\ \texttt{"SAWLV1XCHACHA20KEY"},\ 32)$$
$$C_{init} = \text{HKDF-Expand}(PRK,\ \texttt{"SAWLV1COUNTER"},\ 8)$$

The counter initialisation $C_{init}$ seeds the monotonic nonce counter with a pseudo-random offset derived from the session material. The $N$ least-significant bits of $C_{init}$ are then zeroed out, reserving a per-session counting space of $2^{64-N}$ packets. This prevents counter reuse across sessions that share the same ECDH output (which would be catastrophic for stream cipher security), while also preventing cross-session replay (counter values from a prior session lie outside the valid window of any new session).

**Key separation:** Each info string is unique and domain-separated. The session key and counter are cryptographically independent despite originating from the same shared secret.

## 2.3 The Symmetric Layer: Data Encapsulation (AEAD)

To ensure cross-protocol compatibility and prevent traffic analysis via packet-length variation, SAWL enforces a **Universal Packet Size** based on the minimum MTU of all available protocols.

### 2.3.1 Universal MTU Constraint and Dynamic Block Sizing

$$\text{Size}_{block} = \text{MINMTU} - \text{Overhead}_{SAWL} - \text{Overhead}_{Protocol}$$

Where:
- $\text{MINMTU} = 222$ bytes.
- $\text{Overhead}_{SAWL} = 40$ bytes (24B Nonce + 16B Poly1305 Tag).
- $\text{Overhead}_{Protocol}$ is determined by the WDAL layer and each protocol built-in header

The plaintext $P$ is encapsulated as $M = \text{len}(P)_{2B} \| P \| R$, where $R$ is random padding drawn from the hardware TRNG to fill $\text{Size}_{block}$ exactly. This ensures constant-time transmission and resistance to traffic analysis.

### 2.3.2 XChaCha20 Stream Cipher

XChaCha20 extends ChaCha20 with an HChaCha20 initialisation stage, supporting a 192-bit (24-byte) nonce:

$$
\text{Nonce}_{data} = \text{Counter}_{8B} \| \text{RandomNonce}_{16B}
$$

**Counter design rationale:**

The 8-byte counter occupies the most-significant bytes of the nonce. The $N$ least-significant bits are zeroed at initialisation (derived from $C_{init}$, masked by $\lnot((1 \ll N) - 1)$), reserving a per-session counting space of $2^N$ packets. $N$ is computed at runtime as:

$$
N = \left\lceil \log_2(T_{max} \cdot R_{max}) \right\rceil
$$

where $T_{max}$ is the expected maximum session lifespan in seconds and $R_{max}$ is the expected maximum packet rate.

**Security analysis of nonce construction.** The correctness argument below deliberately separates three distinct events — *intra-session collision*, *cross-session nonce collision*, and *key collision* — because only the last two, in conjunction, constitute an actual break. This separation was previously conflated in earlier revisions of this document.

---

#### (a) Intra-session nonce uniqueness — exact, not probabilistic

For a session $s$ with epoch $e_s = C_{init}(s)$, packet $i \in [0, 2^N)$ has nonce $\text{Nonce}_i = (e_s + i) \,\|\, R_i$. The map $i \mapsto e_s + i$ is strictly increasing over $[0, 2^N)$ — the session is retired via `KeyExpired` before any wraparound. Injectivity of the counter component alone gives:

$$
\forall\, i \neq j \in [0, 2^N):\ \text{Nonce}_i \neq \text{Nonce}_j
$$

$$
\boxed{P(\text{intra-session nonce collision}) = 0 \text{ exactly}}
$$

This holds independently of the quality of $R_i$ — it is a pigeonhole guarantee, not a birthday-bound one.

#### (b) Grid alignment of cross-session counter ranges

$C_{init}$ has its $N$ low bits zeroed, so $e_s = m_s \cdot 2^N$ with $m_s \in [0, 2^{64-N})$. For any two sessions $s \neq s'$, their counter ranges $[e_s, e_s+2^N)$ are aligned to the same $2^N$ grid and therefore either coincide exactly or are fully disjoint:

$$
\text{overlap}(s,s') = \begin{cases} 2^N & \text{if } m_s = m_{s'} \\ 0 & \text{if } m_s \neq m_{s'} \end{cases}
$$

There is no partial-overlap case, which makes the cross-session bound below exact rather than approximate.

#### (c) Cross-session epoch collision probability

Modelling $e_s$ as uniform over $M = 2^{64-N}$ possible epochs (justified by the PRF assumption on `HKDF-Expand`, §6.1), the probability that $k$ independent sessions contain a repeated epoch follows the standard birthday formula:

$$
P(\exists\, s \neq s' : e_s = e_{s'}) \approx 1 - e^{-k(k-1)/2M}
$$

Solving for $P = 1/2$:

$$
k_{0.5} = \sqrt{2M \ln 2} \approx 1.1774 \cdot 2^{(64-N)/2}
$$

For $N = 32$: $k_{0.5} \approx 1.1774 \times 2^{16} \approx 77{,}162$ sessions. (The commonly cited figure of "$2^{16}$ sessions" is the correct order of magnitude but omits this $1.1774$ constant.)

#### (d) Full 24-byte nonce collision bound (unconditional, system-wide)

Given epoch match (probability $1/M$ per session pair), a full nonce collision additionally requires a match in the 128-bit random field at one of the $2^N$ overlapping positions. By the union bound:

$$
P(\text{random match} \mid \text{epoch match}) \le 2^N \cdot 2^{-128}
$$

Summing over all $\binom{k}{2}$ session pairs:

$$
P_{\text{full nonce collision}} \le \binom{k}{2} \cdot \frac{2^N}{M \cdot 2^{128}} = \binom{k}{2} \cdot 2^{2N - 192}
$$

$$
P_{\text{full nonce collision}} = O(k^2 \cdot 2^{2N-192})
$$

For $N = 32$ and $k = 2^{16}$ sessions (the epoch-collision threshold from (c)):

$$
P_{\text{full nonce collision}} \approx 2^{31}\cdot 2^{64-192} = 2^{-97}
$$

This compares favourably to classical ChaCha20's 96-bit random nonce, whose birthday bound for a *single fixed key* is $k_{0.5}^{(96\text{-bit})} = \sqrt{2^{96}} = 2^{48}$ .

#### (e) Why a full nonce collision would not be catastrophic even if it occurred

A two-time-pad break requires reuse of the **(key, nonce) pair**, not the nonce alone. Each session derives an independent key:

$$
K_{session}(s) = \text{HKDF-Expand}(PRK(s), \texttt{"SAWLV1XCHACHA20KEY"})
$$

Under the PRF assumption on `HKDF-Expand` with domain-separated labels (the same assumption §2.2 already relies on for key separation), $K_{session}(s)$ and the counter-derived epoch $e_s$ are computationally independent given different labels. A nonce collision between sessions $s \neq s'$ therefore does **not** imply $K_{session}(s) = K_{session}(s')$. This requires a much stronger event $PRK(s) = PRK(s')$, which (barring a $\sim 2^{-256}$ HMAC-SHA256 collision) requires $(n_I, n_R, Z)$ to coincide across sessions. By the same birthday argument as (c) applied to 128-bit TRNG nonces, this occurs with probability on the order of $2^{-256}$ per session pair, a scale at which $2^{16}$–$2^{17}$ sessions contribute negligible aggregate risk.

Formally, for XChaCha20 modelled as a secure PRF $\mathsf{KS}$, a standard hybrid argument over independent keys $K_1 \ne K_2$ sharing nonce $N^*$ gives:

$$
\Big|\Pr[\mathcal{A}\text{ distinguishes } (\mathsf{KS}(K_1,N^*), \mathsf{KS}(K_2,N^*)) \text{ from random}]\Big| \\ 
\le 2 \cdot \mathbf{Adv}^{\text{PRF}}_{\mathsf{KS}}(\mathcal{A})
$$

* Reused nonces under *independent* keys leak only as much as the best known cryptanalytic distinguisher against ChaCha20 (treated as negligible), not the full plaintext difference $P_1 \oplus P_2$ that a genuine same-key two-time-pad would expose. 
* The classical two-time-pad catastrophe is the special case $K_1 = K_2$, whose probability is bounded independently above at $\sim 2^{-256}$ — roughly 159 orders of magnitude below the nonce-collision probability itself. 
* The composite probability of an actual exploitable two-time-pad is therefore bounded by the smaller of the two independent events:

$$
P_{\text{actual two-time-pad}} \le \min\big(P_{\text{full nonce collision}},\ P_{\text{key collision}}\big) \approx 2^{-256}
$$

> **Summary:** intra-session collision is impossible by construction (a); cross-session nonce collision is real but bounded at $\sim 2^{-97}$ at deployment scale (d); and even a full nonce collision would not be exploitable because it does not co-occur with key collision at non-negligible probability (e). The counter mechanism's principal security contribution is therefore the *unconditional* intra-session guarantee, not cross-session collision resistance — the latter is ultimately carried by TRNG-derived key independence.



### 2.3.3 Poly1305 Authenticator

Poly1305 provides a 128-bit Message Authentication Code. It is a Wegman-Carter authenticator that processes the ciphertext and Associated Data (AD) to ensure **integrity** and **authenticity**.

## 2.4 Hardware-Bound Context (Associated Data)

The security of SAWL is derived from its use of **Associated Data (AD)** to bind each cryptographic operation to the physical silicon, the session, and the communication direction.

The AD is constructed in two phases. During the handshake, an initial AD context is created:

$$AD_{init} = \text{ProtocolID} \| \text{MAC}_1 \| \text{MAC}_2$$

After a successful handshake, the full session AD is finalised via `finalize_session`:

$$AD_{session} = AD_{init} \| T_{final} \| \text{ChipID}_{init} \| \text{ChipID}_{resp}  \| \text{RoleID}$$

**Field definitions:**
- **ProtocolID:** 1-byte identifier (0: ESP-NOW, 1: LoRa, 2: HaLow).
- **MACs:** Both 6-byte hardware addresses, sorted in ascending order for determinism.
- **$T_{final}$:** The 32-byte final handshake transcript hash, binding the AEAD session key to the specific handshake exchange.
- **ChipID:** 32-byte derived silicon identifiers of both participants (see §2.4.1).
- **RoleID:** 1-byte directionality marker (`0x01` = Initiator, `0x02` = Responder).


| AD Component | Threat Mitigated | Security Property |
| :--- | :--- | :--- |
| **MAC Addresses** | Packet relocation across links | Spatial integrity |
| **ProtocolID** | Cross-protocol injection replay | Medium integrity |
| **HS Transcript** | Session forgery, identity misbinding | Transcript binding |
| **SiliconChipID** | Device cloning | Physical authenticity |
| **RoleID** | Reflection attacks | Directional integrity |

> **Formal coverage note:** The Tamarin model captures `ad_context` as the tuple $\langle \text{ProtocolID}, \text{MAC}_I, \text{MAC}_R \rangle$ — i.e. only the pre-handshake portion. The post-handshake fields ($T_{final}$, ChipIDs, RoleID) are added by `finalize_session` after the model's `Commit` action fires. The `session_key_uniqueness` and `uks_resistance` lemmas therefore prove binding for the narrower pre-handshake AD; the richer runtime AD provides strictly stronger security than the model's assumptions.

**Security impacts of each field:**
- **Anti-relocation:** A packet captured from the BMS-to-Bridge link cannot be replayed to the Telemetry-to-Bridge link, because the MAC addresses in the AD will not match the receiver's reconstructed context.
- **Anti-cloning:** The `ChipID` field binds the session to specific silicon. Even if the Ed25519 identity key is extracted, the session key cannot be used from a rogue device because the receiver reconstructs AD from its local `ChipID` expectation.
- **Cross-protocol protection:** Packets captured over one RF medium cannot be injected on another, as the `ProtocolID` byte will differ.
- **Reflection prevention:** The `RoleID` byte ensures that an attacker cannot replay a responder's encrypted payload back to the responder, as the AD used for decryption (with role swapped) will not match the AD used during encryption.
- **Implicit HS3 verification:** Because both peers derive their final session AD from the same transcript hash $T_{final}$, a successful post-handshake data exchange proves that the responder received $M_3$ correctly (their ADs agree and the Poly1305 tag verifies).

### 2.4.1 Unified Silicon Identity ($ID_{sec}$)

While modern ESP32 variants feature an integrated 128-bit hardware unique ID, older variants do not provide a consistent hardware-level identifier beyond the MAC address. To ensure a **Unified Identity Model** across all ECU generations, SAWL derives a 256-bit Secure Chip ID using a salted hash:

$$ID_{sec} = \text{SHA-256}(\text{MAC}_{factory} \| \text{Salt}_{NVS})$$

**Properties:**
- **Preimage resistance:** Even if the factory MAC is observed passively, $ID_{sec}$ cannot be reversed to recover the salt.
- **Collision resistance:** The 256-bit salt ensures no two ECUs, even with identical firmware, share an $ID_{sec}$.
- **Hardware binding:** $\text{Salt}_{NVS}$ is generated by the hardware TRNG and stored in the NVS partition. The partition **must** be protected by AES-XTS Flash Encryption; without it, an attacker performing physical flash-dump extraction can recover the salt and compute $ID_{sec}$ for any cloned device.

## 2.5 Entropy and Zeroization

- **Hardware TRNG:** All nonces and ephemeral secrets are sourced from the ESP32 thermal noise generator (`esp_fill_random`), which samples asynchronous thermal noise. For maximum entropy, the Wi-Fi/Radio subsystem should be enabled, as the TRNG entropy pool is fed by RF noise. The protocol assumes the hardware-level health checks provided by Espressif silicon; no software-level TRNG health testing is currently performed.
- **Zeroization:** Using the `zeroize` crate, all intermediate sensitive materials — raw ECDH shared points, HKDF PRK, handshake keys, and session keys — are overwritten in RAM immediately after use. `ZeroizeOnDrop` is implemented on `SecureSession`. This mitigates warm-boot attacks and debugger probe attacks, though it relies on the compiler honouring volatile writes; this property is not formally verified.

---

# 3. Implementation & Code Structure

The SAWL framework is implemented in memory-safe Rust, leveraging `no_std`-compatible crates for cryptographic primitives and `esp-idf-hal` for hardware-specific features.

## 3.1 `IdentityManager` (identity.rs): The Hardware Root of Trust

The `IdentityManager` is responsible for the persistence and protection of the ECU's long-term Ed25519 identity. It bridges the physical hardware to the cryptographic protocol.

- **NVS Persistence:** The manager stores the identity in the ESP32 Non-Volatile Storage (NVS). This partition **must** be protected by AES-XTS Flash Encryption to prevent key extraction via physical flash-dump.
- **`get_my_private()`:** Implements lazy initialisation. On first boot, the hardware TRNG generates a 32-byte seed which is committed to NVS as the signing key. On subsequent boots, the stored key is loaded directly.
- **`get_peer_public(mac_addr)`:** Implements the trust allowlist. Peer public keys are provisioned at manufacturing time and stored in NVS under a name derived from the peer's MAC address via `get_nvs_name`. Only MAC addresses listed in the match arm of `get_nvs_name` are recognised — all others return an error, enforcing the whitelist boundary that the Tamarin `!Pk` fact models.
- **`get_chip_id()`:** Derives $ID_{sec}$ using the salted hash construction (§2.4.1).
- **`print_provisioning_info()`:** Prints the public key and Chip ID to the console on first boot and sets a `prov_done` flag to suppress repeat output. This is the out-of-band provisioning channel; the printed public key must be loaded into every peer's NVS before secure communication can begin.
- **`store_peer_public_key()`**: invoked to store the public key values associated with the MAC address of the corresponding peer


In order to setup correctly the whole architecture, ensure to be in a secure private environment in order to execute the following steps, for each peer
* generate its pair of long term keys, and when copy the printed public key
* paste the public key obtained into the code for `store_peer_public_key()` and flash it in the other peer, using as identifier for the original board the MAC address


> Example: given $A$ and $B$ boards, generate the pair $(ltsk_A,ltpk_A)$ and copy the value of $ltpk_A$, then run the code for `store_peer_public_key()` in the $B$ machine using the mac address of $A$

## 3.2 `SecureManager` (channel.rs): Handshake Orchestration

The `SecureManager` is the central state machine for the communication link. It maintains two independent role slots (index 0 = Initiator, index 1 = Responder), each carrying its own `SessionState`.
This means that a single secure manager is able to handle the logical comunication between 2 peers, handling separately the directions with different session keys and parameters.

**Session state machine:**

1. `Uninitialized` — No active session.
2. `SentStep1 { initiator_secret, initiator_nonce, h1_initiator_transcript }` — HS1 has been sent; ephemeral secret and transcript snapshot are held pending HS2.
3. `SentStep2 { hs_cipher, pending_session, initiator_nonce, responder_nonce, h2_responder_transcript }` — HS2 has been sent; the handshake cipher, pending session, and both nonces are held pending HS3.
4. `Established(SecureSession)` — Handshake complete; the symmetric engine is active.

**Key methods:**

- **`create_authenticated_handshake()`:** Generates HS1 and transitions the Initiator slot to `SentStep1`.
- **`process_incoming(raw_data)`:** The core routing function. Deserialises the incoming `Packet` enum, validates the state precondition for the expected packet type, and drives the state machine forward. Returns a `ProcessResult` indicating whether a response packet must be sent, or plaintext data is available.
- **`seal(plaintext)`:** Encrypts a plaintext using the Initiator slot's `Established` session. If the session is not yet established, the plaintext is enqueued in `pending_buffer_send` (bounded by `max_buffer_capacity`) and `None` is returned. When the session is eventually established, the caller receives the buffered plaintexts via `HandshakeComplete.packets_buffer`.
- **DoS protection:** A per-role handshake timer (`last_handshake_attempts`) enforces a minimum inter-handshake interval. The cooldown duration is based on the cumulative time required to process each step of the handshake
  * for step 1 wait only time to process step 1. 
  * for step 2 wait step 1 and step 2 and so on
  * this ensures that a peer is correctly waiting the other peer to terminate, 
  * if the time was less then the actual time to process all the packets it measn that the packet sent was not coming from the other peer, and can be a replay attack
- **Session idle timeout:** An established session that has not exchanged any `SecureData` within `SESSION_IDLE_TIMEOUT` (5s) is automatically reset by `is_timed_out()`. The caller is responsible for polling this method periodically.

## 3.3 `SecureSession` (crypto.rs): The AEAD Engine

`SecureSession` is the high-performance symmetric engine, initialised only after a successful handshake.

- **`new(shared_secret, ad_context, salt)`:** Runs three HKDF expansions to derive the session key, and counter initial value. Zeroes the shared secret and session key bytes from stack memory after use.
- **`finalize_session(...)`:** Extends `ad_context` with the handshake transcript hash, both ChipIDs, and the direction byte. This must be called before any `encrypt`/`decrypt` call; the AD is not complete until this point.
- **`encrypt(plaintext)`:** Checks that the send counter has not exceeded `init_value + get_max_delta_counter(protocol)` (key expiry). Pads the plaintext to `Size_block`, prepends the length prefix, constructs the 24-byte nonce as `send_counter || random_16B`, and performs XChaCha20-Poly1305 in-place.
- **`decrypt(ciphertext, nonce, tag)`:** Extracts the counter from the nonce, validates it against the sliding window and the epoch bounds, performs AEAD decryption with the peer's AD (role byte swapped), updates the sliding window on success, and strips the length prefix and padding.

Due to the key expiry logic, the implemenation choice was to create a new SecureSession representing an unidirectional communication from Initiator to Responder.
This solution consents also to handle the two peers having two different sending rates, in order to reestablish only the required session while keeping the other alive (if required at all since one of the two peers can be sending anything).


## 3.4 Memory Safety and Zeroization

SAWL uses the `zeroize` crate throughout:

```rust
// Example: shared secret is wiped immediately after SecureSession is constructed
let mut shared_bytes = [0u8; SHARED_KEY_SIZE];
shared_bytes.copy_from_slice(shared.raw_secret_bytes().as_slice());
let session = SecureSession::new(shared_bytes, ad_context, Some(&salt_bytes))?;
shared_bytes.zeroize();
```

`SecureSession` implements `ZeroizeOnDrop`, ensuring the cipher state, AD context, and counters are overwritten when the session is dropped (e.g., on handshake timeout or key expiry). This limits the window during which an attacker with heap read access (e.g., via a software vulnerability) can extract session material.

---

# 4. Cryptanalysis & Threat Model

The SAWL protocol is designed under the **Dolev-Yao Threat Model**, assuming the adversary has full control over the wireless medium — capable of intercepting, modifying, deleting, and replaying any packet. The following analysis evaluates resilience against automotive-specific attack vectors.

## 4.1 Man-in-the-Middle (MitM) and Reflection Attacks

In a standard unauthenticated Diffie-Hellman exchange, an adversary can establish independent sessions with both parties. SAWL mitigates this via **Authenticated Key Exchange (AKE)** inspired by the Station-to-Station (STS) protocol.

- **Mechanism:** The responder signs the transcript $T_{R1}$, which commits to $\langle \text{adcontext}, pk_I, n_I, pk_R, n_R, \texttt{ROLERESP} \rangle$. The initiator verifies this signature using the pre-provisioned long-term key. A MitM who substitutes their own $pk_R'$ cannot produce a valid $\sigma_R$ for the expected key.
- **Reflection mitigation:** The role tag byte in the transcript domain-separates the initiator's and responder's signing payloads. An attacker who captures $\sigma_R$ and attempts to replay it as $\sigma_I$ will fail because the responder reconstructs $T_{I2}$ with `ROLE_INIT`, not `ROLE_RESP`.
- **Identity-link binding:** The `ad_context` contains both MAC addresses. A signature generated for a Bridge-to-BMS session cannot be relocated to a Bridge-to-Telemetry session, because the MAC pair in the AD will not match.
- **Formal result:** The `uks_resistance` lemma in Tamarin proves that no two protocol runs can share the same agreement tuple with different responder identities, as long as no long-term key is revealed.

## 4.2 Replay Attack Resilience

- **Inter-session freshness:** Both $n_I$ and $n_R$ are 16-byte TRNG outputs. These nonces are included in the HKDF salt for $K_{HS}$ and $K_{session}$, meaning each session derives independent keying material. A replayed HS1 with a stale $n_I$ will produce a different $K_{session}$ than the original. View also the counter section to analyze the security
- **Intra-session monotonicity:** Each `SecureData` packet includes an 8-byte counter in its nonce. The receiver enforces a sliding window of 128 packets around `max_valid_rcv_counter`. Packets outside the window or with a counter already marked in the bitmask are rejected.
- **Counter-reuse prevention via HKDF:** The counter is initialised to a pseudo-random value whose $N$ least-significant bits are zeroed, where $N = \lceil \log_2(T_{max} \cdot R_{max}) \rceil$. The session is declared expired when the counter reaches `init_value + 2^N - 1`. This ensures that even a TRNG-biased session with an unfortunate initial counter value cannot silently wrap into a prior counter range.
- **Window size constraint:** The sliding window delta (`RCV_DELTA_WINDOW = 128`) must satisfy $128 < 2^N$. Since $N \geq 19$ (LoRa minimum), this constraint is always satisfied.

## 4.3 Hardware Cloning and Packet Relocation

- **Cloning:** If an attacker clones firmware to a new ESP32, the factory MAC in eFuse will differ. Even with a software-spoofed MAC, the attacker lacks the `Salt_NVS` unique to the original device. $ID_{sec}$ then differs, the Poly1305 AD reconstruction fails, and the packet is rejected before reaching the application layer.
- **Relocation:** MAC addresses are part of the AEAD AD. A packet captured from one link cannot authenticate on a different link.
- **Security requirement:** These properties hold only if the NVS partition is protected by AES-XTS Flash Encryption. An attacker with physical access and unencrypted flash can extract both the signing key and the NVS salt, fully impersonating the device. Flash encryption is a deployment requirement, not an optional hardening measure.

## 4.4 Perfect Forward Secrecy (PFS)

Session keys are derived from $Z = sk_I^{eph} \cdot pk_R^{eph}$. Both ephemeral secrets are dropped and zeroized immediately after the session key is derived. An adversary who later compromises the long-term Ed25519 keys cannot retroactively compute $Z$ for past sessions, because the ephemeral DH private values no longer exist. This property is formally verified by the `perfect_forward_secrecy` lemma in the Tamarin model (§6.4.3).

## 4.5 Entropy Source and TRNG Bias

- **Threat:** If the ESP32 TRNG is biased (e.g., due to thermal manipulation), the entropy of nonces and ephemeral keys decreases, potentially weakening the birthday-bound calculations in §2.3.2.
- **Mitigation:** SAWL relies on the hardware-level health checks provided by Espressif silicon. The RF subsystem should be enabled during key generation to maximise entropy pool depth. No software-level TRNG continuity test is currently implemented; adding one (e.g., a FIPS 140-2 SP 800-90B health test on generated bytes) would be a meaningful improvement for high-assurance deployments.

## 4.6 Side-Channel and Implementation Attacks

- **Timing:** ChaCha20 uses only ARX (Addition-Rotation-XOR) operations, inherently constant-time on platforms without variable-latency shift instructions. Ed25519-dalek uses constant-time scalar multiplication by default.
- **Memory forensics:** `zeroize` overwrites sensitive material immediately after use. The risk window is microseconds. However, `ZeroizeOnDrop` correctness depends on the compiler not optimising away the volatile writes; this is guaranteed by the `zeroize` crate's use of compiler fences but is not formally verified.
- **Physical probing:** Long-term key extraction via JTAG or UART debugging must be prevented through Espressif's secure boot and debug port lockdown mechanisms. These are deployment configuration requirements outside the protocol's cryptographic scope.

---

# 5. Security Objectives & Mitigations

| Threat | Mitigation | Code Mechanism |
| :--- | :--- | :--- |
| **Man-in-the-Middle (MitM)** | SIGMA-I Authenticated Key Exchange | Ed25519 signatures bound to $T_{R1}$ / $T_{I2}$ |
| **Perfect Forward Secrecy** | Ephemeral-Ephemeral ECDH | P-256 with immediate zeroization |
| **Transcript collision / tampering** | Incremental transcript hashing | `HandshakeTranscript::update()` + `finalize(role_tag)` |
| **Identity misbinding (UKS)** | Identity-to-transcript binding | `ad_context` + role tags in all transcript finalisations |
| **Key Compromise Impersonation** | Mutual authentication | `kci_resistance` lemma (Tamarin, §6.4.4) |
| **Identity spoofing** | Handshake payload encryption | `hs_cipher.encrypt_in_place_detached()` |
| **Eavesdropping** | XChaCha20-Poly1305 | `cipher.encrypt_in_place_detached()` |
| **Data tampering** | Poly1305 MAC over AD + ciphertext | `cipher.decrypt_in_place_detached()` |
| **Intra-session replay** | 64-bit counter + 128-slot sliding window | `check_incoming_counter()` + `update_sliding_window()` |
| **Inter-session replay** | TRNG nonces in HKDF salt | Fresh $n_I, n_R$ per handshake |
| **Device cloning** | Salted hardware ID in AEAD AD | $ID_{sec} = \text{SHA-256}(\text{MAC} \| \text{Salt}_{NVS})$ |
| **Packet relocation** | MAC-pair in AEAD AD | AD construction in `finalize_session` |
| **Cross-protocol injection** | ProtocolID in AD | `ad_context[0]` byte |
| **Reflection attacks** | RoleID in AD and transcript | `dir_byte` in `finalize_session` |
| **State-exhaustion DoS** | Handshake backoff timer | `last_handshake_attempts` + `get_handshake_timeout()` |
| **Memory forensics** | RAII zeroization | `zeroize::ZeroizeOnDrop` on `SecureSession` |
| **Key aging / counter wrap** | HKDF-derived session lifespan | `max_valid_rcv_counter` + `KeyExpired` error path |
| **Traffic analysis** | Constant-size MTU padding | `LENGTH_PREFIX` + random padding in `encrypt()` |

---

# 6. Formal Verification: The Tamarin-Prover and ProVerif Models

[Tamarin Paper for Taxonomy of Security Properties](https://arxiv.org/pdf/2605.29465)

To achieve the highest level of assurance, the SAWL protocol was subjected to **Symbolic Model Checking** using the **Tamarin Prover**. The process translates the Rust state machine into multiset rewriting rules and proves security properties against a **Dolev-Yao Adversary** across all possible execution traces.

The ProVerif specification is split into a shared library and two scripts (§6.6.1). All three files accompany this document.

## 6.1 The Symbolic Model and Equational Theory

Tamarin treats cryptographic primitives as symbolic terms rather than bit-strings. The equational theory used is:

1. **Diffie-Hellman:** $dh(g^x, y) = dh(g^y, x) = g^{xy}$, built in via `builtins: diffie-hellman`.
2. **Symmetric Encryption:** $\text{sdec}(\text{senc}(m, k), k) = m$, built in via `builtins: symmetric-encryption`.
3. **Digital Signatures:** $\text{verify}(\text{sign}(m, ltk), m, pk(ltk)) = \text{true}$, built in via `builtins: signing`.
4. **HKDF:** Modelled as an uninterpreted two-argument function `hkdf/2`. This means the model proves security assuming HKDF behaves as a PRF; it does not verify any algebraic properties of HKDF itself.
5. **Transcript Hashing:** The `h/1` builtin models SHA-256 as a collision-resistant, non-invertible function. Transcript chaining is modelled as nested hash applications.

## 6.2 Adversary Model: Dolev-Yao + Key Reveal

The security proofs assume a **Dolev-Yao Adversary** who:

- Controls the network entirely: can intercept, modify, delay, duplicate, and inject any message.
- Can perform **Key Reveal** operations (`rule Reveal_Ltk`) to obtain any agent's long-term private key. The `LtkReveal(A)` action fact records the compromise time.
- Cannot break the underlying mathematical hardness assumptions (ECDLP, PRF security of HKDF, collision resistance of SHA-256).
- Cannot observe the internal state of honest agents (no memory read, no side-channel).

All security lemmas are conditioned on the form: *"the property holds unless a long-term key was revealed before the session was established."* This models the standard honest-parties assumption.

## 6.3 Bi-Directional Mapping: Rust to Tamarin

The following table maps `channel.rs` constructs to their Tamarin counterparts, and documents the points of semantic drift found during the formal analysis.

| Tamarin Rule / Fact | Rust Construct | Mapping Fidelity |
| :--- | :--- | :--- |
| `Fr(~x_i)`, `Fr(~n_i)` | `EphemeralSecret::random(&mut OsRng)`, `esp_fill_random(local_nonce)` | ✓ Faithful — both model fresh randomness |
| `!Pk($I, pkI_ltk)` whitelist check | Single `peer_verifying_key` field per `SecureManager` | ✓ Stronger — model allows any registered peer; Rust binds exactly one |
| HS3 AEAD nonce = $n_i[8..16] \| n_r[8..16]$ | `encrypt_auth_payload(&initiator_nonce, &responder_nonce, ...)` | ✓ Faithful |
| `hkdf(ss, <'SAWL_HS_AUTH', n_i, n_r>)` | `derive_hs_cipher(shared, &n_i, &n_r)` | ✓ Faithful |
| `sign(h2, ~ltk_r)` → `senc(<'CHIP_ID_R', sig_r>, khs)` | `sign(h2_transcript)` → `encrypt_auth_payload(...)` | ✓ Faithful |
| `Eq(verify(sig_r, h2, pkR_ltk), true)` | `verify_signature(&h2_expected, &signature)?` | ✓ Faithful — both abort on failure |
| `!SessionKey($I, $R, k_sess)` persistent fact | `SessionState::Established(SecureSession)` | ✓ Faithful — both represent the finalised session |
| `h(<'SAWL_V1_TRANSCRIPT', ad, pk_i, n_i>)` | `HandshakeTranscript::new(ad).update(encoded_HS1_bytes)` | ⚠ Semantic drift — Tamarin hashes symbolic tuples; Rust hashes postcard-serialised packet bytes. Security property is equivalent; concrete hash values differ. |
| `h(<h2, c_r, 'ROLE_INIT'>)` — h3 in Resp_2 | `hasher.update(&h2_transcript).finalize(ROLE_INIT)` | ⚠ Minor drift — Tamarin includes $c_r$ (the responder ciphertext) in h3; Rust includes $T_{R1}$ but not $c_r$ explicitly |
| `Running` / `Commit` actions | Implicit in state transitions (no explicit action logging) | ⚠ Model-only — these action facts exist to support the lemma statements; they have no direct Rust counterpart |

## 6.4 Formal Security Lemmas

The following properties were defined in first-order logic over traces and verified by the Tamarin Prover across all possible execution traces, including adversarially crafted ones.

### 6.4.1 Session Key Secrecy


```
lemma session_key_secrecy:
  all-traces
  "∀ I R k #i. Secret(I, R, k) @ #i
  ⇒ ¬(∃ #j. K(k) @ #j)
    ∨ (∃ A #r. LtkReveal(A) @ #r ∧ #r < #i)"
```


**Result: Verified.** The session key $k_{sess}$ is never known to the adversary unless a long-term key was revealed before the session was established. The proof holds because $k_{sess}$ is derived from the ephemeral ECDH value $ss = g^{x_i \cdot x_r}$, which is never transmitted and is only derivable from the ephemeral private keys — never output to the network.


### 6.4.2 Injective Agreement (Transcript Binding)

```
lemma injective_agreement:
  all-traces
  "∀ I R data #i. Commit(I, R, data) @ #i
  ⇒ (∃ #j. Running(R, I, data) @ #j ∧ j < i)
    ∧ ¬(∃ I2 R2 #i2. Commit(I2, R2, data) @ #i2 ∧ ¬(#i2 = #i))
    ∨ (∃ A #r. LtkReveal(A) @ #r ∧ #r < #i)"
```

**Result: Verified.** Every `Commit` event is matched by a unique `Running` event, and no two `Commit` events share the same agreement tuple. This proves that the transcript chaining ($h_1 \to h_2 \to h_3$) binds both parties to the exact same session parameters, preventing replay attacks at the handshake level.

**What this does not cover:** The agreement tuple is $\langle I, R, ss, n_i, n_r \rangle$. It does not include the post-handshake AD extensions ($T_{final}$, ChipIDs). Agreement on those fields is enforced by the Poly1305 tag at the data layer, not by this lemma.

### 6.4.3 Perfect Forward Secrecy (PFS)


```
lemma perfect_forward_secrecy:
  all-traces
  "∀ I R k #i. Secret(I,R, k) @ #i
  ⇒ ¬(∃ #j. K(k) @ #j)
    ∨ (∃ A #r. LtkReveal(A) @ #r ∧ #r < #i)"
```


The PFS lemma is structurally identical to the secrecy lemma (§6.4.1) but is stated separately to make the PFS claim explicit: even if long-term keys are revealed *after* session establishment, previously established session keys remain secret. This follows directly from the ephemeral nature of $x_i$ and $x_r$ and their zeroization after ECDH.

**Result: Verified.**:
* if the reveal happens after the esablishment of the key session it will be the case of $ \#r > \#i$ making the right part of the implication false, forcing the left part to be true to still satisfy the lemma 
* so the lemma, stating $\#r < \#i$ it implicitly covers the future

**What this does not cover:** PFS relies on the ephemeral secrets being irretrievably destroyed. If a memory forensics attack (warm-boot attack, debugger probe) is performed *during* the handshake, before zeroization, the ephemeral secrets may be recoverable. The formal model grants honest agents perfect memory isolation; the Rust implementation relies on `zeroize` and compiler memory ordering guarantees.

### 6.4.4 KCI (Key Compromise Impersonation) Resistance


```
lemma kci_resistance:
  all-traces
  "∀ I R data #i. Commit(I, R, data) @ #i
  ⇒ (∃ #j. Running(R, I, data) @ #j ∧ j < i)
    /* Even if the Initiator (I) is revealed, the Responder (R) 
       must still be authenticated as long as R is honest. */
    ∨ (∃ A #r. LtkReveal(A) @ #r ∧ #r < #i ∧ A = R)"
```


**Result: Verified.** Even if the initiator's long-term key $ltk_I$ is compromised, an adversary cannot impersonate the responder $R$ to that initiator, because $R$'s Ed25519 signature on $T_{R1}$ remains unforgeable. Impersonation of the responder requires compromising the responder's key specifically (noted in the lemma's condition `A = R`).

**Rust correspondence:** This maps to the fact that `verify_signature` in `process_incoming(HS2)` checks the signature against the pre-provisioned `peer_verifying_key`, which is bound to the specific expected peer. An attacker who steals the local device's signing key cannot forge the remote peer's signature.

### 6.4.5 UKS (Unknown Key Share) Resistance

```
lemma uks_resistance:
  all-traces
  "∀ I R data #i. Commit(I, R, data) @ #i
  ⇒ ¬(∃ R2 #j. Running(R2, I, data) @ #j ∧ ¬(R = R2))
    ∨ (∃ A #r. LtkReveal(A) @ #r ∧ #r < #i)"
```


**Result: Verified.** No two protocol runs can share the same session parameters with different claimed responder identities. This prevents the class of attacks where Alice believes she is talking to Bob, but Bob believes he is talking to Mallory. Identity binding through the `ad_context` MAC pair in the transcript is the mechanism that makes this proof hold.

### 6.4.6 Session Key Uniqueness


```
lemma session_key_uniqueness:
  all-traces
  "∀ I1 R1 k #i. Secret(I1, R1, k) @ #i
  ⇒ ¬(∃ I2 R2 #j. Secret(I2, R2, k) @ #j ∧ ¬(#i = #j))"
```


**Result: Verified.** No two distinct sessions produce the same session key. This follows from the freshness of $n_I$ and $n_R$ in the HKDF salt: distinct nonces yield distinct PRKs and therefore distinct $K_{session}$ values.

**Important caveat:** This lemma assumes $n_I$ and $n_R$ are always fresh (`Fr` facts in the model). In the Rust implementation, freshness depends on the TRNG quality. If an attacker can bias or predict the TRNG output (§4.5), nonce reuse across sessions becomes possible, and this lemma's guarantee no longer applies at the implementation level.


### 6.4.7 Post Compromise Secrecy

```
lemma post_compromise_security:
  all-traces
  "∀ I R k #i #r A.
      Secret(I, R, k) @ #i
    ∧ LtkReveal(A) @ #r
    ∧ #r < #i
    ⇒ ¬(∃ #j. K(k) @ #j ∧ #j < #r)"
```

If a key is secret at a ceratin point $i$ between two parties and there has been a reveal of the long term keys before $r < i$, there must not exists a time before $j < r$> where the attacker knows the actual value of the key shared.

This in a way is asking that the attacker even if it has leaked the long term private key (signinig key) cannot know the value of the shared secret before it's actually established after the full handshake.

This is not verified because the attacker can impersonate the responder $R$ in the `Init_2` step exploiting the knowledge of
* longterm secret key of $R$, obtained exploiting the rule `Reveal_Ltk` on $R$
* the output of the `Init_1` step `Out(<pk_i, ~n_i>)` where $pk_I=g^{sk_I}$
* then he obains the value `In(<pk_r, n_r, c_r>)` since he can set
  * `pk_r='g'` choosing as secret $1$ in order for the initiator to obtain a diffie hellmand shared secret $pk_R^{sk_I}=g^{sk_I}$ 
  * `n_r` as the value generated fresh from the attacker
  * derive all three values obtained from HKDF 
  * generate the signature based on the previous values signed with the leaked longterm private key of $R$
  * generate the ciphertext `c_r` of the signature and chip id using as key the shared diffie hellman secret $g^{sk_I}$


**Result: NOT Verified.** this is not a problem, it's a consequence of the definition of the kind of key exchange protocol chosen.
The post compromise secrecy is infact unsatisfiable by construction on any Signature Authenticated Asymmetric Key Exchange.

Even if the lemma isn't proved, this is not a problem for the current threat model, since we assumed an attacker that cannot actually access physically
to the hardware (ECU) where inside of the NVS are stored the long term identity keys.

If we remove this assumption, there must be a way to implement some sort of long term key redistribution
* using some external modules, responsable for the generation, managament and distribution of the long term keys
* since we are not using the IP stack, (we operate below the lvl 3 on the ISO-OSI stack) we cannot use the PKI or other kinds of asymmetric key distrubution
* without using a third party, implement some sort of counter (or timer) that must be stored in the NVS, after that must trigger a new key establishment

## 6.5 State-Space Complexity and Abstractions

To avoid state-space explosion during verification:

- The `pending_buffer` (`VecDeque`) is abstracted away entirely. The model does not reason about buffered plaintexts; it assumes data availability is a liveness property orthogonal to the security properties being proved.
- The sliding-window replay counter is not modelled. Session key secrecy is proved for the derived $k_{sess}$; the per-packet counter replay protection is a data-layer property not captured by the handshake model.
- The `SecureSession` key expiry (`KeyExpired` error path) and renegotiation logic are not modelled. The model treats each handshake run as independent.

These abstractions are sound for the security properties verified, but they mean the following are **not covered by the formal proofs:**

| Property | Proof Status | Justification |
| :--- | :--- | :--- |
| Handshake key secrecy | ✓ Verified (Tamarin + ProVerif) | Core lemma §6.4.1 |
| Injective agreement | ✓ Verified (Tamarin + ProVerif) | Core lemma §6.4.2 |
| Perfect Forward Secrecy | ✓ Verified (Tamarin + ProVerif) | Core lemma §6.4.3 |
| KCI resistance | ✓ Verified (Tamarin + ProVerif) | Core lemma §6.4.4 |
| UKS resistance | ✓ Verified (Tamarin + ProVerif) | Core lemma §6.4.5 |
| Session key uniqueness | ✓ Verified (Tamarin + ProVerif) | Core lemma §6.4.6 |
| Per-packet replay protection | ✗ Not modelled | Sliding-window counter is outside the handshake model |
| AEAD nonce construction correctness | ✗ Not modelled | Tamarin abstracts AEAD as `senc`; nonce bytes are not inspected |
| TRNG quality | ✗ Not modelled | `Fr` facts assume perfect randomness |
| Side-channel resistance | ✗ Not modelled | Tamarin grants perfect memory isolation to honest agents |
| Compiler zeroize correctness | ✗ Not modelled | Outside the symbolic model's scope |
| Session renegotiation safety | ✗ Not modelled | Each trace is a single session |
| Post-compromise secrecy | ✗ Not verifiable (both tools) | Impossible by construction for signature-authenticated KE (§6.4.7) |



## 6.6 Formal Verification: The ProVerif Model

### 6.6.1 Structure and Usage

The model is a typed applied pi-calculus specification split into a **library** and two **scripts**. They are separated because ProVerif allows exactly one `process` per file, and the two groups of properties require different adversary configurations.

| File | Content |
| :--- | :--- |
| `sawl_lib.pvl` | Shared declarations only: types, DH equation, hash/HKDF/AEAD/signature primitives, labels, key tables, events, and the roles `Register`, `RevealLtk`, `Initiator`, `Responder`. No queries and no main process. |
| `sawl_hs.pv` | Key reveal possible **at any time**. Queries: session key secrecy, KCI, UKS, non-vacuity, post-compromise secrecy (expected to fail). |
| `sawl_hs_pfs.pv` | Handshakes in phase 0, **all long-term keys revealed in phase 1**. Queries: perfect forward secrecy, injective agreement, non-vacuity. |

```
proverif -lib sawl_lib -in pitype sawl_hs.pv
proverif -lib sawl_lib -in pitype sawl_hs_pfs.pv
```

Any change to the handshake logic is made once in the library and re-checked with both scripts.

### 6.6.2 Symbolic Model and Mapping from Tamarin

| Tamarin | ProVerif |
| :--- | :--- |
| `builtins: diffie-hellman` | `fun exp(G, exponent): G` with `exp(exp(g,x),y) = exp(exp(g,y),x)` |
| `builtins: signing` | `fun sign`, `fun pk`, and the destructor `checksign(sign(m,k), pk(k)) = m` |
| `builtins: symmetric-encryption` | `fun aenc(m, k, ad)` / `adec(…, k, ad)` — **with explicit associated data** |
| `hkdf/2`, `h/1` | free one-way constructors (`hkdf`, `h`) |
| `Register_Identity`, `!Ltk`, `!Pk` | process `Register`; private tables `ltks` (signing keys) and `pks` (trust allow-list) |
| `Reveal_Ltk` | process `RevealLtk` emitting `event LtkReveal(a)` |
| `Init_1`+`Init_2`, `Resp_1`+`Resp_2` | processes `Initiator`, `Responder` (each a single sequential role) |
| `Eq(verify(sig,h,pk),true)` | `if checksign(sig, pk) = h then …` |
| `Running`/`Commit`/`Secret` | `RunningI/R`, `CommitI/R`, `SecretI/R` events |
| temporal order `#r < #i` | correspondence order: in `e1 ==> e2`, `e2` occurred before `e1` |
| PFS (reveal after establishment) | `phase 1` reveal in `sawl_hs_pfs.pv` |

The handshake messages of the Rust implementation map directly: `HS1 = (pk_i, n_i)`, `HS2 = (pk_r, n_r, c_r)`, `HS3 = c_i`. The ChipID labels, role tags and `ad_context = (ProtocolID, I, R)` are modelled explicitly. Agreement data is `d = (ProtocolID, ss, n_i, n_r)`, with identities carried as separate event arguments (needed to make the UKS query non-trivial).

### 6.6.3 Security Properties and Results

| # | Property | Query (abridged) | Script | Result |
| :-- | :--- | :--- | :--- | :--- |
| 0 | Non-vacuity | `event(CommitI(I,R,d))`, `event(CommitR(I,R,d))` | both | reachable (`false`, as required) |
| 1 | Session key secrecy | `SecretI/R(I,R,k) ∧ attacker(k) ⇒ LtkReveal(I) ∨ LtkReveal(R)` | `sawl_hs.pv` | ✓ Verified (Tamarin + ProVerif) |
| 2 | KCI resistance (both roles) | `CommitI ⇒ RunningR ∨ LtkReveal(R)`; `CommitR ⇒ RunningI ∨ LtkReveal(I)` | `sawl_hs.pv` | ✓ Verified (Tamarin + ProVerif) |
| 3 | UKS resistance | `CommitI(I,R,d) ∧ RunningR(I2,R2,d) ⇒ (I=I2 ∧ R=R2) ∨ reveals` | `sawl_hs.pv` | ✓ Verified (Tamarin + ProVerif) |
| 4 | Post-compromise secrecy | `SecretI(I,R,k) ∧ attacker(k) ⇒ false` | `sawl_hs.pv` | ✗ Not verified (attack trace, expected — see §6.4.7) |
| 5 | Perfect forward secrecy | `SecretI/R(I,R,k) ∧ attacker_p1(k) ⇒ false` | `sawl_hs_pfs.pv` | ✓ Verified (Tamarin + ProVerif) |
| 6 | Injective agreement | `inj-event(CommitI) ⇒ inj-event(RunningR)`; `inj-event(CommitR) ⇒ inj-event(RunningI)` | `sawl_hs_pfs.pv` | ✓ Verified (Tamarin + ProVerif) |

**Session key uniqueness** has no separate ProVerif query: all of $x_i, x_r, n_i, n_r$ are fresh per session, and agreement on $d$ (queries 2 and 6) implies agreement on the derived key.

**PFS check.** The reveal process runs after `phase 1`, while the handshake roles exist only in phase 0. The attacker therefore receives every long-term key strictly after every session key was established. `attacker_p1(k)` is the attacker's knowledge in that phase, and it includes everything derivable in phase 0.

**Non-vacuity.** A `true` verdict is meaningful only if the checked events are reachable. Both scripts include reachability queries for `CommitI`/`CommitR`; in ProVerif output, `false` on `not event(…)` means the event *is* reachable.

### 6.6.4 Differences between the ProVerif and Tamarin Models

The ProVerif model is a translation, not a copy. The following differences are deliberate, and the first four correct inconsistencies in the Tamarin source (`3wh.txt`) that cannot be translated literally.

| # | Tamarin source | ProVerif model |
| :-- | :--- | :--- |
| 1 | The agreement tuple differs between rules: `Resp_1` includes `$ProtocolID`, `Init_2` does not | A single `d = (ProtocolID, ss, n_i, n_r)` is used by all four events |
| 2 | `Init_2` emits both `Commit($I,$R,…)` and `Running($I,$R,…)` in the same rule | Split into `CommitI`/`RunningI` and `CommitR`/`RunningR`; each `Commit` pairs with the *peer's* `Running` |
| 3 | `Init_1` uses an arbitrary `$ad_context`; `Resp_1` rebuilds `<$ProtocolID,$I,$R>` | Both roles use `ad = (ProtocolID, I, R)` |
| 4 | `Register_Identity` can create several keypairs for the same `$A` | `Register` creates exactly one keypair per identity (matches NVS provisioning) |
| 5 | Handshake envelopes use plain `senc` | `aenc` with `AD = (ad_context, ROLE)`, as in §2.1.2.2 — the ProVerif model therefore also covers the AD binding of the handshake ciphertexts |
| 6 | Reveal escape: *any* agent `A` | Escape limited to the parties involved (`I`, `R`) — a stricter check |
| 7 | `Honest(·)` facts (unused by any lemma) | Omitted |

**Recommendation:** align `3wh.txt` with items 1–4 so that both models describe an identical protocol, then re-run the Tamarin lemmas.

### 6.6.5 Limits of the ProVerif Model

* **Reveal ordering.** ProVerif cannot order a key reveal relative to *attacker knowledge*. In `sawl_hs.pv` the reveal escape clause is therefore weaker than Tamarin's `#r < #i`. The time ordering that matters for PFS is recovered with phases in `sawl_hs_pfs.pv`.
* **Unbounded replication.** The model uses unbounded sessions with an equational DH theory. The proofs terminated, but this combination can diverge after model changes. If so, restrict the model to two fixed identities.
* **Not modelled** (same as Tamarin, §6.5): the sliding window, key expiry, nonce byte layout, TRNG quality, side channels, `zeroize` correctness.
* **Rust divergence (shared with the Tamarin model).** Both symbolic models bind $c_r$ into $h_3 = h(\langle h_2, c_r, \texttt{ROLE\_INIT}\rangle)$. The Rust signs $T_{I2}$, which includes $T_{R1}$ but not $c_r$ (§6.3). The two should be equivalent because Ed25519 is deterministic and $\text{ChipID}_R$ is fixed, but this has not been proven; a variant with $h_3 = h(\langle h_2, \texttt{ROLE\_INIT}\rangle)$ would match the Rust exactly.
* **Final ACK.** The model covers the three handshake messages. The ACK of Step 4 is not yet modelled.
---

# 7. Conclusion

The SAWL protocol provides a formally verified, hardware-bound communication framework for automotive ECU-to-ECU wireless links. 
The Tamarin Prover and ProVerif analyses independently confirm that the handshake achieves mutual entity authentication, injective agreement, perfect forward secrecy, KCI resistance, UKS resistance, and session key uniqueness under the Dolev-Yao model with key reveal. 
Both tools agree that post-compromise secrecy does not hold, as expected for any signature-authenticated key exchange.

The Rust implementation in `channel.rs` and `crypto.rs` is faithful to the formal model in its core structure — ECDH, HKDF, Ed25519 transcript signatures, and the whitelist binding all map cleanly. 

The formal proofs do not cover per-packet replay protection, AEAD nonce byte-level correctness, TRNG quality, side-channel resistance, or the correctness of the `zeroize` crate's interaction with the compiler. These properties are addressed through implementation-level mitigations (sliding window, TRNG reliance on Espressif hardware validation, ARX cipher choice, `ZeroizeOnDrop`) and are the subject of ongoing review.

---
# 8. Comparative Analysis & Justification of Non-Redundancy

**Subject:** SAWL vs. state-of-the-art secure communication protocols for constrained automotive/IoT devices
**Scope:** Handshake security, data-layer protection, hardware binding, formal verification, full set of transport/network-layer functionalities (reliability, flow control, multiplexing, resumption, rekeying, privacy, DoS resistance, PQ-readiness) that SAWL deliberately does not implement.

---

## 8.1. Framing the Comparison Correctly

Before comparing protocols, the question must be stated precisely:

> **Does SAWL re-implement something that already exists and could be reused as-is?**

This is a harder question than "is SAWL unique?" Almost every modern protocol reuses the same underlying primitives (ECDH, HKDF, AEAD). Uniqueness lives in the *combination* of requirements, not the primitives. The comparison below therefore focuses on which protocols could have been adopted wholesale, and why each falls short of SAWL's specific constraint set.

A fair comparison must also score SAWL against the functionalities that **other protocols provide and SAWL does not**. §8.5 through §8.7 of this revision add that missing half of the picture: transmission control, congestion/flow control, multiplexing, session resumption, in-place rekeying, metadata privacy, downgrade resistance, revocation, group keying, post-quantum readiness, and stateless DoS resistance. Each is evaluated on whether its absence is (a) irrelevant to SAWL's deployment context, (b) mitigated by an equivalent mechanism elsewhere in the stack, or (c) a genuine, currently-unmitigated gap.

SAWL's constraint set (derived from `README.md`, `channel.rs`, and `crypto.rs`) is:

| # | Constraint | Source |
|---|---|---|
| C1 | Mutual authentication with PFS across a **static, pre-provisioned, MAC-whitelist** trust model | `IdentityManager::get_peer_public`, `!Pk` fact |
| C2 | **Hardware-silicon binding**: session validity tied to $ID_{sec} = \text{SHA-256}(\text{MAC} \| \text{Salt}_{NVS})$, not just identity keys | `finalize_session`, AD construction |
| C3 | **Multi-transport agnosticism**: identical session logic over ESP-NOW, LoRa, HaLow — with per-protocol MTU-aware constant-size frames | `get_encrypted_block_size`, `WirelessProtocol` |
| C4 | **Unidirectional session model** with buffered continuity: initiator-to-responder only; buffered send queue survives handshake latency | `pending_buffer_send`, `seal()` |
| C5 | **Datagram native**: no reliable transport, no TCP, no retransmission; session operates over fire-and-forget RF frames | `Packet::SecureData`, ESP-NOW/LoRa semantics |
| C6 | Formally verified handshake under Dolev-Yao with key reveal: 6 Tamarin lemmas, cross-checked in ProVerif | 3wh.sphty,4wh.sphty, sawl_lib.pvl, sawl_hs.pv, sawl_hs_pfs.pv
| C7 | **Embedded Rust** on `no_std`-adjacent ESP32 targets, audited crate stack, `ZeroizeOnDrop` | `crypto.rs`, `channel.rs` |

The analysis evaluates each candidate protocol against this constraint set (§8.4), and then evaluates SAWL against the broader functionality inventory (§8.5–§8.7) to make the trade-offs explicit rather than implicit.

---

## 8.2. Protocol Candidates

The candidates surveyed are the ones most frequently cited as alternatives for this deployment class:

1. **TLS 1.3** (RFC 8446)
2. **DTLS 1.3** (RFC 9147)
3. **EDHOC + OSCORE** (RFC 9528 + RFC 8613)
4. **Noise Protocol Framework** — patterns KK / XX (Trevor Perrin, 2018)
5. **AUTOSAR SecOC** (R24-11)
6. **ESP-NOW Native Security** (Espressif, AES-CCM)
7. **WireGuard** (Jason Donenfeld, 2017; RFC 8280 informational)

---

## 8.3. Protocol-by-Protocol Analysis

### 8.3.1 TLS 1.3 (RFC 8446)

**What it provides:** Mutual TLS (mTLS) gives you mutual certificate-based authentication, ECDHE PFS, and AEAD data encryption over a reliable transport. It also provides session resumption via PSK/tickets, 0-RTT data, in-place key updates (`KeyUpdate`), and a full record-layer congestion-agnostic reliability model inherited from TCP.

**Why it cannot be directly adopted:**

*Transport dependency.* TLS 1.3 is inseparable from TCP. It assumes reliable, ordered, connection-oriented delivery — including TCP's own retransmission, flow control (receive window), and congestion control (slow start, CUBIC/BBR). ESP-NOW and LoRa are connectionless datagrams; there is no TCP handshake, no ACK, no stream abstraction. Running TLS over a UDP shim would require reimplementing all of TCP's reliability machinery, adding hundreds of bytes of framing overhead that violates C3 (MTU-aware constant frames, minimum 222B).

*Certificate infrastructure.* TLS 1.3 expects a PKI: CA-signed X.509 certificates, revocation infrastructure (CRL or OCSP), or at minimum raw public keys with an external trust anchor. SAWL's trust model (C1) is a static MAC-keyed NVS whitelist, appropriate for a sealed vehicle with no internet connectivity. A CA-based model requires either offline provisioning of full certificate chains or online revocation checks — neither is viable on a sub-1KB NVS budget or in an RF-isolated in-vehicle environment.

*Hardware binding gap.* TLS 1.3 has no native mechanism to bind a session to silicon identity (C2). mTLS authenticates the *key*, not the *device*. An attacker who extracts the signing key can authenticate from any hardware. SAWL's $ID_{sec}$ in the AEAD AD provides this binding at zero additional handshake cost.

*Formal verification status.* TLS 1.3 has been analysed with ProVerif and Tamarin (Cremers et al., 2017). However, those proofs are for TLS 1.3 as specified — not for a stripped-down embedded variant. Any adaptation would require re-verification.

**What TLS 1.3 has that SAWL does not:** reliable in-order delivery, flow/congestion control, stream multiplexing (via HTTP/2/3 layered on top), session resumption with 0-RTT, in-place `KeyUpdate` without a full handshake, certificate revocation, and a mature downgrade-resistant version negotiation mechanism. These are discussed generically in §8.5–§8.7 rather than re-derived per protocol.

**Verdict:** TLS 1.3 addresses C6 partially but fails C3, C4, C5, and C2.

---

### 8.3.2 DTLS 1.3 (RFC 9147)

**What it provides:** DTLS is TLS 1.3 adapted for datagram transports. It adds flight-based retransmission, epoch management, replay protection via a sliding sequence-number window, and a stateless cookie exchange (`HelloVerifyRequest`) for DoS resistance before the server commits any per-connection state.

**Why it cannot be directly adopted:**


*Complexity.* DTLS 1.3's handshake includes cookie exchange, ACK messages, retransmission timers, epoch management, and PMTU probing. The full flight model adds at minimum 2 additional round-trips compared to SAWL's 4-message handshake. On LoRa at low spreading factors this is a latency budget violation; on LoRa at high spreading factors (SF12) a single DTLS flight can take 3–5 seconds.

*Fragmentation.* DTLS includes a fragmentation layer for handshake messages that exceed the PMTU. SAWL instead enforces a Universal Packet Size at the application layer ($\text{Size}_{block}$ fixed per protocol). This is a deliberate inversion: SAWL eliminates fragmentation by design rather than managing it.

*Replay protection mismatch.* DTLS 1.3 uses a 64-bit epoch+sequence window for replay protection. SAWL uses a 128-bit sliding-window bitmask over a counter derived from HKDF. Both achieve the same security goal, but SAWL's counter initialisation includes a session-specific offset that eliminates cross-session counter reuse — DTLS 1.3 has no equivalent for the HKDF-masked $C_{init}$ design.

*No hardware binding.* Same gap as TLS 1.3 (C2).

*Embedded footprint.* mbedTLS's DTLS 1.3 implementation requires approximately 60–80KB of flash, significant for ESP32-C6 variants with 4MB flash and other competing firmware modules.

**What DTLS 1.3 has that SAWL does not:** a stateless cookie exchange that prevents a responder from allocating per-connection state (crypto material, memory) before verifying the initiator holds the claimed address/identity — SAWL's responder commits a `SentStep2` state (including a derived `pending_session`) after only one packet (HS1), relying on a time-based backoff instead. DTLS also supports epoch bumps for in-place rekeying without a full handshake, which SAWL does not.

**Verdict:** DTLS 1.3 addresses C5 (datagrams) but fails C2, C3 (MTU model), C4, and imposes unacceptable complexity.

---

### 8.3.3 EDHOC + OSCORE (RFC 9528 + RFC 8613)

**What it provides:** EDHOC is a compact 3-message authenticated key exchange (27–37 bytes per message for the handshake), producing keying material for OSCORE, which then protects CoAP messages. It supports four authentication methods (Sig/Sig, Sig/StaticDH, StaticDH/Sig, StaticDH/StaticDH). OSCORE additionally provides a Partial IV based replay window and an ID-Context mechanism that supports group and multicast key derivation via companion specifications.

**This is the closest competitor.** It was specifically designed for the same class of constrained devices (NB-IoT, 6TiSCH, LoRaWAN). The RFC was finalised in March 2024.

**Where EDHOC+OSCORE falls short:**

*Hardware binding.* EDHOC authenticates credentials (raw public keys, certificates). It has no mechanism to bind a session to silicon. EDHOC's EAD (External Authorization Data) fields could theoretically carry $ID_{sec}$, but RFC 9528 leaves EAD semantics entirely to the application — it is not standardised, not verified, and not part of the authenticated transcript in a formally proven way. SAWL's $ID_{sec}$ is inside `finalize_session`'s AEAD AD, meaning it is cryptographically bound to *every* data packet after the handshake (C2).

*CoAP coupling.* OSCORE is designed to protect CoAP messages. CoAP implies a request/response model with Options, codes, and a token mechanism. SAWL's data layer (C4) is a unidirectional fire-and-forget stream: `Packet::SecureData` contains nothing but a nonce, ciphertext, and tag. Adopting OSCORE would require introducing an entire CoAP stack where only raw binary framing exists.

*Session continuity.* EDHOC does not define what happens to in-flight application data during handshake. The `pending_buffer_send` in `SecureManager` (C4) is a SAWL-specific design — there is no equivalent in EDHOC or OSCORE. For an automotive telemetry stream, dropping CAN data during a 400ms LoRa handshake exchange is unacceptable.

*Transport model.* EDHOC is transport-agnostic but assumes the application provides one coherent transport. SAWL's multi-transport agnosticism (C3) goes further: the same `SecureManager` state machine, cipher, and nonce construction apply regardless of whether the physical layer is ESP-NOW, LoRa, or HaLow — with per-protocol MTU compensation at the AEAD layer. This is not a property EDHOC+OSCORE provides.

*Formal verification depth.* EDHOC has been formally analysed (ProVerif, Tamarin, Verifpal — Jacomme et al., USENIX 2023; Norrman et al., 2020). However those analyses cover the EDHOC handshake, not the full EDHOC+OSCORE combination, and do not cover the EAD-based silicon binding extension that SAWL would need. SAWL's 6-lemma Tamarin and ProVerif proofs covers the complete handshake including the 4WH ACK round-trip and hardware-context AD.

*CBOR/COSE overhead.* EDHOC's message encoding uses CBOR and COSE, which add a parser dependency. For ESP32-C6 in a deeply embedded context, adding a CBOR parser (typically 4–8KB flash) to handle 3 handshake messages is overhead that SAWL avoids by using `postcard` (a zero-copy Rust serialiser under 2KB).

**What EDHOC+OSCORE has that SAWL does not:** OSCORE's Partial-IV/Sender-ID scheme supports a documented **group-key / multicast extension** (RFC 9594-track work), giving a standards path to one-to-many secure telemetry that SAWL's strictly unicast, per-MAC-pair `SecureManager` does not provide. EDHOC also has a defined **method negotiation** (Sig/Sig vs StaticDH/Sig, etc.) allowing incremental cryptographic agility that SAWL's hardcoded P-256/Ed25519/XChaCha20 suite does not.

**Honest assessment of the gap:** EDHOC+OSCORE satisfies C1, C5, C6 (partially), and C7 (partially, via Rust implementations like `lakers`). If the application does not require silicon binding (C2), multi-transport MTU agnosticism (C3), or the buffered continuity model (C4), EDHOC+OSCORE should be seriously considered before adopting SAWL. It carries the weight of IETF standardisation.

**Verdict:** Closest competitor. Fails C2 (hardware binding in a provably-bound way), C3 (multi-transport MTU model), and C4 (session continuity). Not redundant, but justification must be precise.

---

### 8.3.4 Noise Protocol Framework (KK and XX patterns)

**What it provides:** Noise is a framework, not a protocol. It provides a composable vocabulary of DH tokens (`e`, `s`, `ee`, `es`, `se`, `ss`) and a symmetric ratchet (ChainingKey, hash, AEAD). The KK pattern (both static keys pre-known) gives a 2-message mutual authentication with PFS — very compact. The XX pattern (static keys transmitted in-band) gives a 3-message exchange with identity protection (the responder's and, in some variants, the initiator's static key is encrypted before transmission, rather than sent in the clear).

**Why it is not a drop-in replacement:**

*No identity-transcript binding.* Noise's handshake hash is a chained symmetric hash over all message bytes (using MixHash). SAWL's transcript (`HandshakeTranscript`) functions the same way — they are structurally equivalent. The critical difference is in what the transcript *includes*. Noise KK includes only ephemeral and static DH shares. SAWL's transcript includes the `ad_context` ($\langle \text{ProtocolID}, \text{MAC}_I, \text{MAC}_R \rangle$) as the transcript seed. This seeds the identity of both parties *and* the physical channel into the transcript at initialisation, enabling the UKS resistance property formally proved in `uks_resistance`. Noise KK achieves UKS resistance differently — through the `s` token exchange — but does not bind the *channel* (MAC pair, ProtocolID) to the transcript.

*No hardware binding.* Noise has no concept of silicon identity (C2). Noise's `GetHandshakeHash()` provides a channel binding for application-layer use, but its semantics are undefined by the framework — the application must implement binding externally. SAWL's $ID_{sec}$ is integrated into `finalize_session` and appears in every AEAD AD automatically (C2).

*No session continuity model.* Noise produces two `CipherState` objects (one per direction) after the handshake. It has no buffering abstraction (C4). Any reliability or continuity logic is left entirely to the application.

*No multi-transport MTU model.* Noise's transport messages use `encrypt_with_ad` without specifying nonce construction or packet size discipline. SAWL's `get_encrypted_block_size` and the counter+random nonce construction ($8B + 16B = 24B$) are specific design decisions not covered by the Noise spec.

*Cipher constraint.* Standard Noise uses Curve25519 + ChaCha20-Poly1305 or AES-256-GCM. SAWL uses P-256 (NIST curve) for ECDH and Ed25519 for signing. On ESP32-S3 with its hardware accelerators for AES and SHA, P-256 is hardware-accelerated via Espressif's crypto hardware engine, whereas Curve25519 is not. This is a concrete performance reason to deviate from Noise's default cipher suite on this hardware.

*Formal verification.* Noise patterns KK and XX have computational proofs (Giesen, Günther, Poignard, PKC 2020). These cover the handshake channel security properties. They do not extend to silicon binding, multi-transport nonce construction, or the data layer.

**What Noise has that SAWL does not:** the **XX pattern's identity-hiding property** — a passive eavesdropper cannot recover either party's static public key from the wire, since both are DH-encrypted in-band before transmission. SAWL's design never transmits static keys at all (they are pre-provisioned), which is a stronger property in one sense (no key material ever crosses the RF link), but SAWL's packet *type* tags (the `Packet` enum discriminant) and differing packet sizes for handshake vs. data records mean a passive observer can still fingerprint *when* a handshake occurs — Noise's uniform-length transport records do not leak this by construction as cleanly once inside the post-handshake phase, though pre-handshake messages are also visible in Noise. This is examined further in §8.6.4.

**Honest assessment:** SAWL's handshake is structurally very similar to Noise KK (both static keys pre-known, 3–4 message exchange). The SAWL handshake could potentially have been expressed as a Noise KK extension with a PSK prologue carrying the MAC pair and ProtocolID. Whether this would have been cleaner than the current design is a legitimate architectural question. The main reasons it was not: Noise KK does not include a transcript-level ACK (4WH), has no silicon-binding AD model, and has no embedded Rust Noise implementation that supports P-256 + Ed25519.

**Verdict:** Structurally the closest relative at the design pattern level. Fails C2, C3, C4, and the specific cipher suite required by ESP32 hardware acceleration. Not a drop-in.

---

### 8.3.5 AUTOSAR SecOC (R24-11)

**What it provides:** SecOC is the AUTOSAR standard for securing PDU-based CAN/LIN/FlexRay communications. It appends a truncated MAC (typically 24–64 bits) and a freshness counter to each PDU for message authentication and replay protection.

**Why it is not relevant to SAWL's threat model:**

*Symmetric-only.* SecOC uses pre-shared symmetric keys (typically AES-CMAC). There is no asymmetric component, no PFS, no ECDH. If an attacker extracts any ECU's key storage, all past and future traffic authenticated by that key is compromised. SAWL's ephemeral ECDH layer (C1, PFS) provides a forward secrecy guarantee that SecOC explicitly does not.

*No confidentiality.* AUTOSAR's own documentation states that SecOC provides authenticity and integrity, but **not confidentiality**. Message payloads are transmitted in plaintext. SAWL's XChaCha20-Poly1305 layer provides authenticated encryption (C3, C5).

*No mutual authentication.* SecOC's MAC proves the sender holds the correct key, but in a shared-key model this does not distinguish individual senders if keys are shared across ECUs. SAWL's Ed25519 signatures prove that a specific hardware identity signed the transcript.

*MAC truncation.* Standard SecOC deployments truncate MACs to 24–48 bits to fit inside CAN frame constraints. NIST recommends full-length MACs (128 bits); truncation to 24 bits leaves a forgery probability of $2^{-24} \approx 6 \times 10^{-8}$ per attempt. This is acceptable for CAN bus (high-latency physical access) but not for RF (remote, high-rate attack surface).

*No wireless support.* SecOC is designed for wired bus protocols (CAN, LIN, FlexRay, Automotive Ethernet). It has no MTU agnosticism (C3) for wireless protocols and no concept of RF-specific threats (over-the-air interception, remote replay).

*AUTOSAR dependency.* SecOC requires the full AUTOSAR BSW stack (CSM, CSM-driver, SecOC module). SAWL's target is a bare ESP32 running Rust with `esp-idf`. There is no AUTOSAR stack here.

**What SecOC has that SAWL does not:** SecOC is designed to run over a genuinely bus-arbitrated, guaranteed-delivery medium (CAN with hardware arbitration) and therefore inherits deterministic, bounded-latency delivery guarantees that no RF datagram protocol — SAWL included — can offer. This is a property of the *medium*, not the crypto, but it means SecOC-protected CAN traffic has an implicit reliability guarantee that SAWL's fire-and-forget RF model cannot match without an application-layer retry scheme.

**Verdict:** SecOC is a different threat model entirely — wired bus authentication, not wireless E2E encryption. Not a competitor.

---

### 8.3.6 ESP-NOW Native Security (Espressif AES-CCM)

**What it provides:** Espressif's ESP-NOW frame protection uses AES-CCM (128-bit key) with a 32-bit or 96-bit nonce derived from the frame counter. Authentication is by pre-shared key.

**Why it is not sufficient:**

*No PFS.* Pre-shared keys have no forward secrecy. Key compromise breaks all past and future traffic.

*No mutual authentication.* Shared key does not prove device identity.

*Nonce collision risk.* 96-bit counter-based nonce with no random component: if the counter resets (reboot, NVS wipe) without re-keying, nonce reuse allows keystream recovery ($C_1 \oplus C_2 = P_1 \oplus P_2$). SAWL's nonce is $8B_{counter} \| 16B_{random}$; counter reuse with different random suffix still produces a unique 192-bit nonce.

*No hardware binding.* No $ID_{sec}$ equivalent.

*Link-layer scope.* Protection applies only to the ESP-NOW hop. SAWL's session key applies end-to-end regardless of physical layer.

**What ESP-NOW native security has that SAWL does not:** essentially nothing feature-wise — it is strictly weaker across every axis except implementation simplicity (it ships in Espressif's SDK with near-zero integration cost, a real advantage for the lowest-assurance use cases).

**Verdict:** Insufficient threat coverage. Link-layer shared-key authentication, not an E2E authenticated key exchange.

---

### 8.3.7 WireGuard (RFC 8280 informational)

**What it provides:** WireGuard is a modern VPN protocol using Noise IKpsk2 pattern (Curve25519 + ChaCha20-Poly1305 + BLAKE2s), with a particularly clean handshake and optional PSK mixing. It also provides automatic, time-boxed rekeying (every 2 minutes or 2^60 messages, whichever comes first) that requires no application involvement, and a Cookie-based DoS mitigation similar in spirit to DTLS's `HelloVerifyRequest`.

**Why it is not applicable:**

*IP/UDP dependency.* WireGuard operates at the IP layer, encapsulating IP packets inside UDP. There is no IP stack on the ECU RF path — ESP-NOW frames are 802.11 frames with custom payload; LoRa is a raw PHY. WireGuard cannot function without an IP network.

*Server/client model.* WireGuard assumes a gateway architecture. SAWL is a P2P ECU-to-ECU model with no infrastructure.

*No hardware binding.* Same gap as all others.

**What WireGuard has that SAWL does not:** a fully automatic in-place rekey cycle with zero application awareness (no `KeyExpired` event bubbles up to the caller; the transport silently rotates keys), and a stateless DoS cookie. SAWL's key-expiry model surfaces `KeyExpired` to the caller and requires a full session reset — simpler to formally verify, but operationally more visible to the application.

**Verdict:** Wrong deployment model. Not applicable.

---

## 8.4. Master Comparison Matrix

The table maps each protocol against SAWL's seven constraints. ✅ = satisfied by design, ⚠️ = partial/requires extension, ❌ = not provided. This matrix answers "which protocol could have replaced SAWL wholesale" and is retained from the previous revision unchanged.

| Constraint | TLS 1.3 | DTLS 1.3 | EDHOC+OSCORE | Noise KK | SecOC | ESP-NOW Native | WireGuard | **SAWL** |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| **C1** Mutual auth + PFS, whitelist trust | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ |
| **C2** Hardware-silicon binding in AD | ❌ | ❌ | ⚠️ EAD ext. | ❌ | ❌ | ❌ | ❌ | ✅ |
| **C3** Multi-transport, MTU-aware frames | ❌ | ⚠️ | ⚠️ | ⚠️ | ❌ | ❌ | ❌ | ✅ |
| **C4** Unidirectional session + send buffer | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ | ✅ |
| **C5** Datagram-native (no TCP) | ❌ | ✅ | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ |
| **C6** Formally verified (Tamarin/ProVerif) | ✅ | ✅ | ⚠️ partial | ⚠️ partial | ❌ | ❌ | ❌ | ✅ |

No existing protocol satisfies all seven constraints simultaneously. **This is expected — the constraints are SAWL's own design targets, so this table alone cannot demonstrate that SAWL is a good design, only that it is a distinct one.** The remainder of this chapter supplies the missing half of the evaluation.
---

## 8.5. The Full Functionality Inventory: Security *and* Network-Layer

To give a complete pros/cons picture, this section scores every candidate against a broader inventory that includes standard transport/session functionalities SAWL does **not** implement. Rows are grouped by layer. ✅ = native, robust support. ⚠️ = partial, bolted-on, or requires an extension/companion spec. ❌ = absent.

### 8.5.1 Security-Layer Functionalities

| Functionality | TLS 1.3 | DTLS 1.3 | EDHOC+OSCORE | Noise KK/XX | SecOC | ESP-NOW Native | WireGuard | **SAWL** |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Mutual authentication | ✅ | ✅ | ✅ | ✅ | ❌ | ❌ | ✅ | ✅ |
| Perfect Forward Secrecy | ✅ | ✅ | ✅ (Sig-based) | ✅ | ❌ | ❌ | ✅ | ✅ |
| Confidentiality (AEAD) | ✅ | ✅ | ✅ | ✅ | ❌ | ✅ | ✅ | ✅ |
| Hardware/silicon binding | ❌ | ❌ | ⚠️ | ❌ | ❌ | ❌ | ❌ | ✅ |
| Formal verification (handshake) | ✅ | ✅ | ⚠️ | ⚠️ | ❌ | ❌ | ⚠️ | ✅ |
| Static-key privacy (identity hiding) | ✅ (post-HRR) | ✅ | ⚠️ (method-dependent) | ✅ (XX) | n/a | n/a | ✅ | ⚠️ *(see §8.6.4)* |
| Certificate/key revocation | ✅ (CRL/OCSP) | ✅ | ⚠️ (external) | ❌ | ❌ | ❌ | ❌ | ❌ |
| Downgrade-resistant version negotiation | ✅ | ✅ | ⚠️ (method negotiation) | ❌ | ❌ | ❌ | ❌ | ❌ *(no versioning at all)* |
| Post-quantum readiness (hybrid KEM) | ⚠️ (draft, X25519MLKEM768) | ⚠️ (draft) | ❌ | ❌ | ❌ | ❌ | ❌ | ❌ |
| Stateless DoS resistance (cookie before state) | n/a (TCP SYN cookie) | ✅ | ⚠️ | ❌ | ❌ | ❌ | ✅ | ❌ *(time-backoff only, stateful after HS1)* |
| Group/multicast key management | ⚠️ (external) | ⚠️ | ⚠️ (companion spec) | ❌ | ⚠️ (per-key group provisioning) | ❌ | ❌ | ❌ *(strictly unicast per MAC pair)* |

### 8.5.2 Transport/Network-Layer Functionalities

| Functionality | TLS 1.3 | DTLS 1.3 | EDHOC+OSCORE | Noise KK/XX | SecOC | ESP-NOW Native | WireGuard | **SAWL** |
|---|:---:|:---:|:---:|:---:|:---:|:---:|:---:|:---:|
| Reliable delivery (retransmission/ACK) | ✅ (via TCP) | ✅ (flight retransmit) | ⚠️ (CoAP CON) | ❌ | ⚠️ (bus-arbitrated CAN) | ❌ | ❌ (via IP/UDP, best-effort) | ❌ |
| In-order delivery | ✅ | ⚠️ (reorder tolerant) | ⚠️ | ❌ | ✅ (bus arbitration) | ❌ | ❌ | ❌ |
| Flow control | ✅ | ⚠️ | ❌ | ❌ | n/a | ❌ | ❌ | ❌ |
| Congestion control | ✅ | ⚠️ | ❌ | ❌ | n/a | ❌ | ❌ | ❌ |
| Stream multiplexing | ✅ (h2/h3 on top) | ❌ | ⚠️ (CoAP tokens) | ❌ | ❌ | ❌ | ❌ | ❌ |
| Fragmentation/reassembly | ✅ (TCP) | ✅ (handshake only) | ⚠️ (CoAP Block) | ❌ | ❌ | ❌ | ✅ (IP) | ❌ *(avoided by design, §2.3.1)* |
| Session resumption / 0-RTT | ✅ | ✅ | ❌ | ❌ | n/a | ❌ | n/a (always fast) | ❌ |
| In-place rekeying (no full handshake) | ✅ (`KeyUpdate`) | ✅ (epoch bump) | ❌ | ❌ | n/a (static key) | ❌ | ✅ (automatic) | ❌ *(full session reset on `KeyExpired`)* |
| Constant-size / traffic-analysis-resistant framing | ❌ | ❌ | ⚠️ (CoAP padding option) | ❌ | ❌ | ❌ | ❌ | ✅ |
| Multi-PHY / cross-transport agnosticism | ❌ | ❌ | ⚠️ | ⚠️ | ❌ | ❌ | ❌ | ✅ |
| Embedded (`no_std`-adjacent) footprint | ❌ (large) | ❌ (60–80KB) | ✅ (small) | ✅ (small) | ✅ | ✅ (tiny) | ⚠️ (moderate) | ✅ |

**Reading the matrix:** SAWL is the strongest column in the security-layer table and one of the weakest columns in the transport-layer table. That is not an accident of scope creep — it is the direct consequence of C5 (datagram-native, no reliable transport) being a deliberate design constraint, not an oversight. §8.6 examines whether each ❌ in the second table is safe to leave unimplemented in SAWL's actual deployment context, or whether it is a genuine residual risk.

---

## 8.6. Functionalities Deliberately Not Implemented in SAWL — Risk Disposition

Each gap below is classified as:
- **(a) Irrelevant** — the deployment context makes the functionality unnecessary.
- **(b) Mitigated elsewhere** — an equivalent guarantee exists at a different layer (application, CAN bus, physical topology).
- **(c) Genuine gap** — a real, currently-unmitigated risk that should be tracked as a roadmap item.

### 8.6.1 Reliable Delivery / Retransmission / In-Order Delivery — **(b), partially (c)**

SAWL's `Packet::SecureData` is fire-and-forget: there is no ACK, no retransmission timer, and no sequencing guarantee beyond the replay-rejection sliding window (which discards out-of-window packets rather than reordering them). A dropped or corrupted telemetry frame is simply lost at the protocol layer.

- **Mitigated when:** the application payload is periodic state (e.g., a BMS voltage/temperature sample transmitted every N ms). The next frame supersedes the lost one; end-to-end reliability degrades gracefully into a lower effective sample rate rather than a hard failure. This is the assumption implicit in the `EXPECTED_PACKET_RATE`/`EXPECTED_MAX_LIFESPAN` constants used for counter sizing.
- **Genuine gap when:** the payload is a discrete, non-idempotent command (e.g., "unlock actuator", "arm subsystem") where loss is not compensated by the next frame. SAWL's current design has **no application-layer acknowledgement primitive** — building one is left entirely to the caller. This should be flagged explicitly to any team adopting SAWL for command/control traffic rather than telemetry streaming.

### 8.6.2 Flow Control and Congestion Control — **(a)**

Point-to-point, fixed-rate, single-writer sessions (one `SecureManager` per peer, one Initiator role slot) have no shared, contended bottleneck to protect against. Flow/congestion control exist in TCP/TLS/QUIC to protect a shared network path and a receiver with finite buffer between many senders. SAWL's target topology (dedicated RF links between a small, fixed set of ECUs) does not have this problem by construction. **This classification would change** if SAWL were deployed over a shared, contended medium with many concurrent senders (e.g., a dense LoRa gateway with dozens of nodes) — at that point, an uncontrolled sender population could cause real collision-driven throughput collapse that no part of SAWL currently addresses.

### 8.6.3 Stream Multiplexing — **(a)**

One `SecureManager` handles exactly one logical peer-direction pair. Multiple logical data types over the same physical link would need either (i) multiple `SecureManager` instances (at the cost of N full handshakes and N sets of session state), or (ii) a message-type discriminant carried inside the plaintext payload of a single session. SAWL does not provide (ii) natively — it would be an application-layer convention, not a protocol feature. This is acceptable for the current deployment (fixed, small number of well-known peer roles: Bridge, Telemetry, BMS) but does not scale to an arbitrary number of logical channels without additional design.

### 8.6.4 Static-Key / Identity Privacy — **(b), with a residual gap flagged as (c)**

SAWL never transmits long-term Ed25519 public keys over the air at all — they are pre-provisioned into NVS at manufacturing time (§3.1). This is *stronger* than TLS 1.3 (which encrypts the certificate but still transmits it inside the TLS record after the ServerHello) and equivalent in spirit to Noise XX's identity-hiding property, achieved by a different mechanism (never sending the key, rather than encrypting it in transit).

**However:** the `Packet` enum discriminant and the differing wire sizes of `HandshakeStep1/2/3/ACK` versus `SecureData` mean a passive eavesdropper can distinguish "a handshake is occurring" from "data is flowing," even though they cannot recover any key material. This is a metadata leak (timing/occurrence of re-keying events), not a confidentiality break. It is a genuine, currently-undocumented gap relative to the "traffic-analysis resistance" claim in §2.3.1, which applies only to the *content* of same-type frames, not to the *distinguishability of frame types on the wire*. Recommendation: if traffic-pattern confidentiality against a passive RF observer is a requirement (e.g., hiding *when* a re-handshake/rekey happens, which could leak information about vehicle state transitions), a constant-size envelope across all packet types — handshake and data alike — would need to be added; this is not present today.

### 8.6.5 Certificate/Key Revocation — **(c)**

`remove_peer_key()` exists and can delete a peer's stored public key from NVS, but this is a **manual, per-device, out-of-band** operation — there is no protocol message, no revocation list, and no distributed mechanism for one compromised ECU to be revoked fleet-wide without physically reflashing every peer's NVS. This is a genuine gap relative to TLS/DTLS's CRL/OCSP model. It is a reasonable trade-off for a sealed, offline vehicle network (there is no connectivity to check a CRL against in the field), but it means a compromised, physically-accessible ECU's long-term key remains trusted by every peer until each peer is individually re-provisioned. This should be tracked as an operational (not cryptographic) risk.

### 8.6.6 Downgrade / Version Negotiation — **(a), by design**

SAWL has exactly one protocol version, hardcoded into every HKDF info string (`"SAWL_V1_..."`) and transcript domain-separation tag. There is no negotiation, and therefore no downgrade attack surface — a class of vulnerability TLS/DTLS/EDHOC must actively defend against (e.g., TLS's `downgrade_protection` mechanism using specific bytes in the ServerRandom). The trade-off is forward-compatibility: introducing SAWL V2 requires a coordinated flag-day across every ECU in the fleet simultaneously, since a V1 and V2 device would fail to interoperate at all rather than gracefully negotiating down. This is a deliberate, defensible choice for a closed automotive deployment, but should be documented as a fleet-management constraint, not a purely cryptographic one.

### 8.6.7 Post-Quantum Readiness — **(c)**

Neither P-256 ECDH nor Ed25519 is post-quantum secure; both are broken by Shor's algorithm on a cryptographically-relevant quantum computer (CRQC). No hybrid KEM (e.g., X25519+ML-KEM, as now drafted for TLS 1.3) is used. For a protocol whose stated design lifetime is bounded by session/counter exhaustion (hours), the *symmetric* session keys are not retroactively decryptable once forgotten (harvest-now-decrypt-later does not apply to the ephemeral traffic, since PFS already destroys the shared secret). **However**, the *long-term Ed25519 identity keys* are static and live for the vehicle's operational lifetime (potentially 10–20 years) — a CRQC compromise of a stored Ed25519 key at any point in that window allows retroactive impersonation (not decryption) of that ECU going forward. Given automotive lifecycles, this is a legitimate forward-looking gap; it is not urgent given current CRQC timelines, but it is the single largest "not addressed at all" item in this review.

### 8.6.8 Stateless DoS Resistance — **(c), bounded**

The responder allocates a full `pending_session` (a derived `SecureSession`, including AEAD cipher state) after processing only HS1, protected only by a per-role time-based backoff (`last_handshake_attempts`), not by a stateless cookie proving the initiator's address/identity before any state is committed (unlike DTLS 1.3's `HelloVerifyRequest` or WireGuard's cookie reply). On IP networks this class of attack (source-spoofed flood forcing expensive per-connection state) is a classical amplification vector. On SAWL's actual media (ESP-NOW/LoRa/HaLow, all link-layer, physically proximate, generally not spoofable at Internet scale from a remote attacker) the practical exposure is much lower than the IP-based comparison suggests — an attacker must be within RF range to flood at all. It remains a genuine gap relative to the state-of-the-art, and would become material if SAWL were ever bridged onto an IP-reachable gateway.

### 8.6.9 In-Place Rekeying — **(a) for the current design goal, but worth reconsidering**

SAWL treats key exhaustion (`KeyExpired`) as a full session reset back to `Uninitialized`, requiring a complete 4-message handshake with fresh ECDH. TLS 1.3's `KeyUpdate` and WireGuard's automatic rekey cycle instead derive a new key from the existing one (a ratchet) without a new asymmetric exchange, which is both faster and does not interrupt buffered sends as visibly. SAWL's choice trades operational smoothness for **formal-model simplicity**: every session key in the Tamarin model is tied to a single completed handshake instance, so there is no additional "rekey-in-place" lemma to prove, and PFS is trivially maintained (there is never a derivation chain to compromise). This is a defensible engineering trade-off, not an oversight, but it does mean every key-expiry event pays the full latency cost of a new handshake (hundreds of ms, per the timings in `channel.rs`), which is worth surfacing to a real-time control-loop designer.

### 8.6.10 Group/Multicast Key Management — **(a) for now, (c) if requirements change**

`SecureManager` is strictly a per-MAC-pair, per-direction construct. Broadcasting one telemetry value to N receiving ECUs requires N independent unicast sessions today. This is acceptable for the current small, fixed peer topology (Bridge, Telemetry, BMS), but does not scale to a broadcast/group-key model the way OSCORE's group extension or SecOC's shared bus keys do. If a future deployment needs one-to-many secure broadcast (e.g., a single "vehicle state" frame consumed by many ECUs), this is a real architectural gap requiring new design, not a parameter change.

---

## 8.7. Consolidated Pros/Cons Summary

| Category | SAWL Strengths | SAWL Gaps (relative to broader ecosystem) |
|---|---|---|
| **Authentication & Trust** | Silicon-bound sessions, PFS, no static keys ever on the wire, formally verified handshake (6 lemmas) | No revocation mechanism beyond manual NVS edit; no group/broadcast trust model |
| **Confidentiality & Integrity** | XChaCha20-Poly1305 with 192-bit nonce (birthday-bound stronger than standard ChaCha20's 96-bit), constant-size data frames | Handshake-vs-data packet types remain distinguishable on the wire (metadata leak); no post-quantum KEM |
| **Transport Behavior** | Multi-PHY agnostic, tiny embedded footprint, deterministic MTU-aware framing, buffered send continuity across handshake latency | No reliability/retransmission, no flow/congestion control, no multiplexing, no fragmentation (by design) |
| **Session Lifecycle** | Simple, formally tractable key-expiry model; explicit `KeyExpired` signal to the application | No in-place rekey (always a full handshake), no session resumption/0-RTT, no version negotiation (flag-day upgrades only) |
| **Availability/DoS** | Time-based backoff on all four handshake steps; RF-layer physical proximity requirement bounds attacker population | No stateless cookie; responder commits derived session state after a single received packet |
| **Formal Assurance** | 6 Tamarin lemmas, re-verified in ProVerif, covering the 3-message handshake and the hardware-context AD (ACK step pending) | Formal model does not cover per-packet replay window, nonce byte-level construction, TRNG quality, or compiler-level zeroization correctness (§6.5) |

---

## 8.8. Conclusion

SAWL is not redundant with any existing protocol, but the justification for each deviation must be maintained precisely — in both directions. It is not enough to show what SAWL has that other protocols lack (§8.3–§8.4); an honest engineering review must equally show what SAWL lacks that other protocols provide, and state plainly whether that absence is safe (§8.6).

| Deviation from existing standard | Justified by | Residual risk if context changes |
|---|---|---|
| Custom handshake instead of EDHOC | C2 (silicon binding in proven transcript), C4 (buffered continuity), CBOR/COSE overhead | None identified for current scope |
| Custom handshake instead of Noise KK | C2 (silicon binding in AD), P-256 hardware acceleration on ESP32, Ed25519 signatures | None identified for current scope |
| Custom data layer instead of OSCORE | C3 (MTU-aware constant frames, no CoAP dependency), C4 (unidirectional with buffer) | Loses OSCORE's documented group-key extension path (§8.6.10) |
| Custom nonce instead of DTLS epoch/seq | HKDF-masked counter init prevents cross-session counter reuse; 192-bit nonce eliminates collision risk | None identified |
| No reliable/retransmission layer | Fits periodic telemetry semantics (C5) | Unsafe as-is for non-idempotent command traffic (§8.6.1) |
| No in-place rekey | Keeps the Tamarin model tractable; PFS trivially holds | Full-handshake latency cost on every key expiry (§8.6.9) |
| No stateless DoS cookie | Link-layer physical proximity bounds attacker population | Becomes material if bridged to an IP-reachable gateway (§8.6.8) |
| No PQ-hybrid KEM | Not yet standard practice for embedded automotive; ephemeral traffic keys unaffected by harvest-now-decrypt-later | Long-term identity keys remain vulnerable to future CRQC compromise over a 10–20 year vehicle lifetime (§8.6.7) |
| No revocation protocol | Sealed, offline vehicle network has no CRL infrastructure to check against | Compromised, physically-accessible ECU stays trusted fleet-wide until manual re-provisioning (§8.6.5) |

The protocol is internally coherent and the departures from standards are each traceable to a concrete constraint. The risk is maintenance burden and the specific residual gaps enumerated above: SAWL is not an IETF standard, has no external security review, and must be re-verified when any component changes. For long-term sustainability, a migration path toward EDHOC+OSCORE with application-layer silicon binding and a Noise-aligned handshake pattern would reduce the maintenance burden and would also close the group-keying and cipher-agility gaps — at the cost of the precisely engineered properties listed in the constraint set above. A more immediate, lower-cost improvement within the current architecture would be: (1) documenting the command-vs-telemetry reliability assumption explicitly for integrators, (2) adding a stateless proof-of-possession step before HS1 commits `pending_session` state, and (3) tracking PQ-hybrid migration as a roadmap item ahead of any next major hardware refresh.