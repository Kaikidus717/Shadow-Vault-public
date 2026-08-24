# 📄 Shadow Vault Technical Whitepaper
**Version:** 2.5 (Hardened)
**Subject:** Zero-Knowledge Security, Tor-Native Routing, and Autonomous Monero Billing

---

## 1. Authentication: Client-Side Argon2id & Zero-Knowledge
Shadow Vault operates on a strict **Zero-Knowledge (ZK)** principle. The server never has access to the user's password or unencrypted files.

### **1.1. Key Derivation**
- **Algorithm**: Argon2id (the winning algorithm of the Password Hashing Competition).
- **Process**: When a user enters their 12-word mnemonic, the frontend (A or B) performs the hashing client-side.
- **Salting**: A combination of a per-user salt and a global server salt is used.
- **Output**: The result is a 256-bit key used for session authentication and a separate key derivation for symmetric file encryption (AES-GCM).

### **1.2. Memory Hardness**
By using Argon2id, the system is resistant to GPU-based brute-force attacks. The memory-hardness parameters are tuned to ensure that even with massive hardware, cracking a mnemonic is computationally infeasible.

---

## 2. Infrastructure: Isolated Tor-Native Routing
Access to Shadow Vault is designed to be anonymous by default, leveraging the Tor network for both inbound and outbound traffic.

### **2.1. Inbound (Hidden Service)**
- The application exposes a **Tor v3 Hidden Service**.
- This enables access via a `.onion` address, bypassing the standard DNS system and hiding the physical location of the server.
- The `tor-hidden-service` container acts as a gateway, only allowing traffic to the `shadow-vault` backend.

### **2.2. Outbound (Tor Proxying)**
- All external communications, including Monero node synchronization and DMS notifications (Proton/Telegram), are routed through an isolated `tor-socks` container.
- This prevents "leaks" where the server's real IP might be exposed to a public blockchain node or email provider.

---

## 3. Monero Integration: The "Robin Sweep" Logic
Standard payment processing often relies on centralized trackers. Shadow Vault implements a decentralized, self-custodial billing engine.

### **3.1. Individual Subaddressing**
- Every user is assigned a unique **Monero Subaddress** derived from the master wallet view-key.
- The system monitors the blockchain for incoming transfers to these specific subaddresses.

### **3.2. Payout Automation (Robin Sweep)**
- The "Robin Sweep" is a background task that identifies "parked" funds in the hot wallet.
- **Auto-Logic**: When a balance exceeds a configured threshold (e.g., 0.01 XMR), the system automatically initiates a `sweep_all` transaction to a pre-defined cold storage address.
- **Confirmation Guard**: Quota is only granted after **3 confirmations (~6 minutes)** and sweeping only occurs after internal balance verification, preventing "double-spend" or "mempool quota" exploits.

---

## 4. Resident Security: MemProtect & Metadata Scrubbing
Shadow Vault treats data on disk and data in memory with equal scrutiny.

### **4.1. MemProtect (RAM Protection)**
- Encryption keys are kept in memory using a custom **MemProtect** layer (via `Mlocker`).
- The keys are locked in RAM to prevent them from being swapped to the disk (swap space) and are zeroed out immediately if the service crashes or restarts.

### **4.2. Automatic Metadata Scrubbing**
- To prevent accidental identity leaks via file metadata (JPEG/PNG Exif), the backend automatically implements a "Clean-on-Upload" bridge.
- **Process**: Images are decoded into raw pixel data and re-encoded. This process strips GPS data, timestamps, and device identifiers before the file is encrypted and saved.

---

## 5. Summary of Architecture
| Component | Technology | Security Benefit |
| :--- | :--- | :--- |
| **Auth** | Argon2id | Resistant to brute-force and credential stuffing. |
| **API** | Go (Golang) | Type-safe, high-performance, and memory-safe binary. |
| **Cache** | Redis 7 | High-speed sessions with LRU eviction. |
| **Traffic** | Tor (v3) | Metadata-private networking and location hiding. |
| **Payments** | Monero RPC | Censorship-resistant, private billing. |

---
*This document serves as the technical blueprint for the Shadow Vault security model.*
