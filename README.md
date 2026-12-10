# ColdVault v0.1 (Beta)

**ColdVault** is a lightweight, local Windows desktop vault built in C++ (Win32 API, CNG, Direct3D 11, and Media Foundation). It encrypts sensitive files, images, audio/video media, and confidential notes on disk, and decrypts/streams them **directly in RAM without creating temporary plaintext files on disk**.

> **Beta Notice:** `v0.1` is an early beta release intended for testing and feedback. Please keep backups of critical data and verify the SHA-256 checksum before running.

---

## Security Architecture & Data Protection

* **Authenticated Chunked Encryption (`AES-256-GCM`):** Every vault entry is encrypted in 64 KB chunks using Windows CNG (`bcrypt.lib`) with per-chunk derived nonces and GCM authentication tags to detect tampering or corruption.
* **Key Derivation (`PBKDF2-HMAC-SHA256`):** Encryption keys are derived from your master password using 250,000 iterations of PBKDF2-HMAC-SHA256 and cryptographically secure random salts (`BCryptGenRandom`).
* **Master Lock Verification (`vault.lock`):** On first launch, your password initializes an encrypted master lock file (`vault.lock`). Subsequent sessions verify the password before exposing the vault file index or decrypting any records.
* **Zero-Temp-File RAM Streaming:**
  * **Images:** Decrypted in memory and rendered via `IStream` and GDI+ without touching the file system.
  * **Video & Audio:** Streamed directly from a locked memory buffer via a custom `IMFByteStream` and `IMFMediaEngine` pipeline backed by Direct3D 11 and DXGI surfaces.
* **Locked Memory & Auto-Hide (`DeepTxt`):**
  * All `.txt` records use the encrypted `DEEPTXT_V1::` container format.
  * Decrypted text is stored inside `VirtualAlloc` + `VirtualLock` page-locked RAM buffers (`LockedBuffer`) to prevent swapping to disk.
  * Sensitive text automatically hides when the application window loses focus (`WM_ACTIVATE`) and is wiped from memory using `SecureZeroMemory` upon locking, clearing, or exit.
* **In-Vault Password Rotation:** Accessible via the **About -> Change Password** dialog while unlocked; verifies the current master password and re-encrypts all `.vault` entries, `DeepTxt` payloads, and `vault.lock` with the new password.

---

## Verification (SHA-256)

* **Binary:** `coldvault v0.1.exe` (ColdVault v0.1)
* **SHA-256:** `4793F5A4ABA39472B02D618E5B3D89D6333FFD8002EBCDB9A0BCDF88A5F982F3`
  
## Key Features

* **Clean Lock Screen:** Minimalist startup lock screen (`ColdVault v0.1`) keeping file lists and viewers hidden until unlocked.
* **Built-in Encrypted Note Editor:** Create, view, toggle visibility, and update encrypted `.txt` notes directly inside the vault.
* **Flicker-Free Responsive Viewer:** Double-buffered (`BackBuffer`) rendering with `HALFTONE` scaling, row-pitch alignment, dynamic window resizing (`820x480` minimum size), and playback controls (pause/resume, -5s/+5s seek).
* **Zero External Dependencies:** Native Win32 C++ executable using built-in Windows APIs (`bcrypt`, `gdiplus`, `d3d11`, `mfplat`).

---

## System Requirements & Build

* **OS:** Windows 10 / Windows 11
* **Tech Stack:** C++17, Win32 API, Windows CNG (`bcrypt.lib`), GDI+, Direct3D 11, Media Foundation
* **License:** MIT License
