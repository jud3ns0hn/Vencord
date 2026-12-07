# E2EEncryption (v2 — Hybrid Post-Quantum) — Vencord Plugin

Hybrid Post-Quantum End-to-End Encryption (E2EE) for Discord built directly into Vencord.

## Cryptographic Architecture

1. **1:1 DM Key Exchange (Hybrid Post-Quantum):**
   - **ML-KEM-768 (NIST FIPS 203)** via `@noble/post-quantum` **+** **ECDH P-384** (Web Crypto API).
   - Both secrets (80 bytes = 640 bits of combined classical + post-quantum entropy) are combined via transcript-bound **HKDF-SHA512**.
   - **Explicit 256-bit Key Confirmation** in `ACK` (constant-time check) + symmetric **SHA-512 Safety Number** for out-of-band MITM verification.
   - **Strict TOFU Protection:** Identity key changes trigger an explicit warning instead of silently overwriting.
2. **Message Encryption (Per-Message Keys & Traffic-Analysis Resistance):**
   - Every message generates a fresh **256-bit random salt** + **96-bit random IV** and derives a unique per-message **AES-256-GCM** key via **HKDF-SHA512**.
   - **32-byte bucket padding** with random fill hides exact plaintext lengths.
   - **AAD binding** (`v2:scope:channelId:authorId:salt`) prevents replay or cross-channel ciphertext transplantation.
3. **Selected Discord Channels & Group DMs:**
   - **256-bit random key** (128-bit post-quantum security) or **PBKDF2-SHA512 (600,000 iterations)** with channel-bound salt.
   - **Lossless Key Rotation:** Previous keys are retained locally so older messages stay readable after rotating keys.
   - **PQ-Safe Key Sharing:** Share channel keys securely over an established Hybrid PQ 1:1 DM with one click.

## Build & Install

```bash
pnpm install
pnpm build
pnpm inject
```
Restart Discord (`Ctrl + R`) and enable **E2EEncryption** under **Settings → Vencord → Plugins**.
