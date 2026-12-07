# E2EEncryption (v2 — Hybrid Post-Quantum) — Vencord Userplugin

Maximale, **Post-Quantum-sichere Ende-zu-Ende-Verschlüsselung** für Discord direkt in Vencord.

## Krypto-Architektur (jeder Schritt gehärtet)

1. **1:1 DM-Schlüsselaustausch (Hybrid Post-Quantum):**
   - **ML-KEM-768 (NIST FIPS 203)** via `@noble/post-quantum` **+** **ECDH P-384** (Web Crypto API).
   - Beide Secrets (80 Bytes = 640 Bit kombinierte Entropie) werden über **HKDF-SHA512** mit vollständigem **Transcript-Binding** (beide User-IDs, beide P-384 Public Keys, ML-KEM Public Key & Ciphertext) kombiniert.
   - **Explizite 256-Bit Key-Confirmation** im `ACK` (Constant-Time-Vergleich) + gemeinsame **SHA-512 Sicherheitsnummer** zum Abgleich gegen MITM.
   - **Strikter TOFU-Schutz:** Ändert sich die Identität eines Kontakts, wird gewarnt statt stillschweigend überschrieben.
2. **Nachrichtenverschlüsselung (Per-Message Keys & Traffic-Analysis-Schutz):**
   - Jede einzelne Nachricht generiert ein zufälliges **256-Bit-Salt** + **96-Bit-IV** und leitet per **HKDF-SHA512** einen eigenen, einmaligen **AES-256-GCM-Schlüssel** ab (kein Nonce-Verschleiß).
   - **32-Byte Bucket-Padding** mit Zufallsbytes vor der Verschlüsselung, damit Discord nicht einmal die exakte Nachrichtenlänge erkennen kann.
   - **AAD-Bindung** (`v2:scope:channelId:authorId:salt`) verhindert Replay- oder Kanal-Verschiebungsangriffe.
3. **Ausgewählte Discord-Channels & Gruppen-DMs:**
   - **256-Bit Zufallsschlüssel** (128-Bit Quantensicherheit) oder **PBKDF2-SHA512 mit 600.000 Iterationen** (OWASP-Standard) + Channel-gebundenem Salt.
   - **Verlustfreie Schlüsselrotation:** Alte Channel- und DM-Sitzungsschlüssel werden lokal aufbewahrt, sodass historische Nachrichten nach einer Rotation weiterhin lesbar bleiben.
   - **PQ-sicheres Teilen:** Channel-Schlüssel können per Klick verschlüsselt über eine Hybrid-PQ 1:1 DM geteilt werden.

## Installation & Build

```bash
pnpm add @noble/post-quantum
pnpm build
pnpm inject
```
Danach Discord neu laden (`Ctrl + R`) und **E2EEncryption** unter **Einstellungen → Vencord → Plugins** aktivieren.
