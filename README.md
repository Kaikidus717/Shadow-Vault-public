#  Shadow Vault 

> **A professional, high-security digital safe for your files.**
> **Zero-Knowledge Architecture • Dead Man's Switch • Monero-Powered Payments**

---

## � Table of Contents
1. [Quick Start (One-Click Launch)](#-quick-start)
2. [Configuration Guide (Crucial Setup)](#-configuration-guide)
3. [Setting Your Monero Addresses](#-setting-your-monero-addresses)
4. [Setting Up Email & Telegram Notifications](#-setting-up-notifications)
5. [Understanding the Vault Features](#-understanding-vault-features)
6. [Troubleshooting & Help](#-troubleshooting)

---

## 🚀 Quick Start
Shadow Vault is designed to be easy to run even if you aren't a developer.

1. **Install Docker Desktop**: Download and install it from [docker.com](https://www.docker.com/).
2. **Launch the Vault**: Open your computer's terminal (Command Prompt on Windows, Terminal on Mac) and type:
   ```bash
   cd shadow-vault
   docker-compose up -d --build
   ```
3. **Access Your Vault**:
   - Open your browser to: `http://localhost:8080`
   - Your private **Onion Address** (for anonymous access) will be found in the file: `tor-keys/hostname`

---

## ⚙️ Configuration Guide
Most settings are controlled by a file named `.env`. This is where you put your "keys" and "passwords."

### **How to Create Your Configuration File**
1. Find the file named `.env.example`.
2. **Rename it** to simply `.env`.
3. Open it with any text editor (Notepad, TextEdit, etc.).

### **Step-by-Step Security Setup**
Inside the `.env` file, change these specific lines:

#### **1. The "Global Salt" (Critical)**
This is a master key that keeps your passwords safe. Do not share it!
- Find: `SHADOW_VAULT_GLOBAL_SALT=`
- Go to [random.org](https://www.random.org/strings/) or type any long random sentence after the `=` sign.
- **Example**: `SHADOW_VAULT_GLOBAL_SALT=MySuperSecureLongKey123!@#`

#### **2. Database Encryption (Optional but Recommended)**
- `SHADOW_VAULT_DB_PASSWORD=SetYourOwnPasswordHere`
- `SHADOW_VAULT_DB_SALT=AnyRandomString`

---

## 🪙 Setting Your Monero Addresses
This is where the money goes when users pay for storage.

**File to Edit**: `backend/config.json`

Open this file and look for `"main_xmr_addresses"`. Replace the existing addresses with your own Monero wallet address (the one starting with a 4):

```json
{
  "main_xmr_addresses": [
    "48YourMoneroAddressHere...", // Replace this!
    "48YourOptionalBackupAddress..."
  ],
  "sweep_enabled": true,
  "sweep_min_amount": 1000000000
}
```

---

## � Setting Up Notifications (DMS)
The "Dead Man's Switch" can notify your loved ones or coworkers via Email or Telegram if you don't check in.

**File to Edit**: `.env`

### **Option A: Proton Mail (Recommended)**
Use this if you have a Proton account:
- `SHADOW_VAULT_PROTON_USER=your_email@proton.me`
- `SHADOW_VAULT_PROTON_PASS=your_app_password_not_login_password`

### **Option B: Telegram**
Receive alerts directly on your phone:
- `SHADOW_VAULT_TELEGRAM_BOT_TOKEN=GetThisFrom@BotFatherOnTelegram`

### **Option C: Brevo (Standard Email)**
- `SHADOW_VAULT_BREVO_API_KEY=xkeysib-your-key-here`

---

## 🛡️ Understanding Vault Features
Shadow Vault is "Zero-Knowledge," meaning **nothing is ever saved on the server in a way that the admin can read.**

- **The Mnemonic (12 Words)**: When you create an account, you get 12 words. **If you lose these, you lose your data.** There is NO "Forgot Password" button.
- **Automatic Privacy**: When you upload photos, the vault automatically **strips out location data (GPS)** and camera info so your identity stays hidden.
- **Dead Man's Switch**: You set a timer (e.g., 7 days). If you don't "Check In" by clicking a button, the vault automatically emails your files to the people you chose.

---

## 🔧 Troubleshooting

### **Monero Wallet issues?**
The wallet needs to connect to the Monero network over Tor. On the first launch, it may say "waiting for connection" for up to 2-3 minutes while Tor builds its secure tunnel. **This is normal.**

### **Resetting the Vault**
If you want to start completely fresh and delete all users and files:
```bash
docker-compose down -v
rm -rf data/
docker-compose up -d --build
```

---

