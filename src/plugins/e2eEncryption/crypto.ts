/*
 * Vencord Userplugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 *
 * Security architecture:
 * - 1:1 DM Key Exchange: Hybrid ECDH (P-384) + ML-KEM-768 (NIST FIPS 203)
 *   combined via transcript-bound HKDF-SHA512 with explicit 256-bit key confirmation MAC.
 * - Message Encryption: Per-message 256-bit random salt -> HKDF-SHA512 -> unique AES-256-GCM key
 *   + 96-bit random IV + AAD binding (version, scope, channelId, authorId, salt)
 *   + 32-byte bucket padding with random fill (hides exact message lengths).
 * - Selected Channels: 256-bit random key or PBKDF2-SHA512 (600,000 iterations, channel-bound salt)
 *   + per-message HKDF-SHA512 -> AES-256-GCM.
 */

import { ml_kem768 } from "@noble/post-quantum/ml-kem.js";

const textEncoder = new TextEncoder();
const textDecoder = new TextDecoder();

export const WIRE_PREFIX = "[E2EE2:";
export const WIRE_REGEX = /^\[E2EE2:(D|C|H|A|K):([^\]]+)\]$/;

export const PROTOCOL_SUITE_LABEL = "Hybrid PQ: ECDH P-384 + ML-KEM-768 • HKDF-SHA512 • AES-256-GCM";
const PADDING_BLOCK_SIZE = 32;
const PBKDF2_ITERATIONS = 600_000;

export type WirePacket =
    | { type: "DM2"; payload: string; }
    | { type: "CH2"; keyId: string; payload: string; }
    | { type: "HELLO"; p384PubB64: string; mlkemPubB64: string; }
    | { type: "ACK"; p384PubB64: string; mlkemCtB64: string; confirmTagB64: string; }
    | { type: "CHKEY2"; payload: string; };

export interface SerializedIdentityV2 {
    p384PublicKeyB64: string;      // 97 bytes uncompressed P-384 point
    p384PrivateKeyJwk: JsonWebKey;
    mlkemPublicKeyB64: string;     // 1184 bytes ML-KEM-768 public key
    mlkemSecretKeyB64: string;     // 2400 bytes ML-KEM-768 secret key
    createdAt: number;
}

export interface ChannelKeyInvitePayload {
    channelId: string;
    channelName?: string;
    keyB64: string; // Raw 32-byte AES-256 root key (base64url)
}

export function bytesToBase64Url(bytes: Uint8Array): string {
    let binary = "";
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
        binary += String.fromCharCode(...bytes.subarray(i, i + chunkSize));
    }
    return btoa(binary).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function base64UrlToBytes(b64url: string): Uint8Array<ArrayBuffer> {
    let b64 = b64url.replace(/-/g, "+").replace(/_/g, "/");
    while (b64.length % 4 !== 0) b64 += "=";
    const binary = atob(b64);
    const bytes = new Uint8Array(new ArrayBuffer(binary.length));
    for (let i = 0; i < binary.length; i++) {
        bytes[i] = binary.charCodeAt(i);
    }
    return bytes;
}

export function bytesToHex(bytes: Uint8Array): string {
    return Array.from(bytes, b => b.toString(16).padStart(2, "0")).join("").toUpperCase();
}

export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
    if (a.length !== b.length) return false;
    let diff = 0;
    for (let i = 0; i < a.length; i++) {
        diff |= a[i] ^ b[i];
    }
    return diff === 0;
}

function concatBytes(...arrays: Uint8Array[]): Uint8Array<ArrayBuffer> {
    const total = arrays.reduce((sum, arr) => sum + arr.length, 0);
    const out = new Uint8Array(new ArrayBuffer(total));
    let offset = 0;
    for (const arr of arrays) {
        out.set(arr, offset);
        offset += arr.length;
    }
    return out;
}

/**
 * Pad plaintext to a multiple of PADDING_BLOCK_SIZE (32 bytes) with random padding
 * to resist traffic-analysis message-length fingerprinting.
 * Format: [uint16_be(plainLen) || plaintext || randomPadding]
 */
function padPlaintext(plaintext: string): Uint8Array<ArrayBuffer> {
    const plainBytes = textEncoder.encode(plaintext);
    if (plainBytes.length > 65535) {
        throw new Error("Message is too long for E2EE padding");
    }
    const rawLen = 2 + plainBytes.length;
    const paddedLen = Math.ceil(rawLen / PADDING_BLOCK_SIZE) * PADDING_BLOCK_SIZE;
    const out = new Uint8Array(new ArrayBuffer(paddedLen));

    out[0] = (plainBytes.length >>> 8) & 0xff;
    out[1] = plainBytes.length & 0xff;
    out.set(plainBytes, 2);

    if (paddedLen > rawLen) {
        const padSlice = new Uint8Array(paddedLen - rawLen);
        crypto.getRandomValues(padSlice);
        out.set(padSlice, rawLen);
    }
    return out;
}

function unpadPlaintext(padded: Uint8Array): string {
    if (padded.length < 2) {
        throw new Error("Invalid padding");
    }
    const plainLen = (padded[0] << 8) | padded[1];
    if (2 + plainLen > padded.length) {
        throw new Error("Corrupted message length");
    }
    return textDecoder.decode(padded.subarray(2, 2 + plainLen));
}

export function parseWirePacket(content: string): WirePacket | null {
    if (!content) return null;
    const trimmed = content.trim();
    if (!trimmed.startsWith(WIRE_PREFIX)) return null;

    const match = WIRE_REGEX.exec(trimmed);
    if (!match) return null;

    const [, kind, body] = match;
    switch (kind) {
        case "D":
            return { type: "DM2", payload: body };
        case "C": {
            const sep = body.indexOf(":");
            if (sep <= 0) return null;
            return { type: "CH2", keyId: body.slice(0, sep), payload: body.slice(sep + 1) };
        }
        case "H": {
            const parts = body.split(":");
            if (parts.length !== 2 || !parts[0] || !parts[1]) return null;
            return { type: "HELLO", p384PubB64: parts[0], mlkemPubB64: parts[1] };
        }
        case "A": {
            const parts = body.split(":");
            if (parts.length !== 3 || !parts[0] || !parts[1] || !parts[2]) return null;
            return { type: "ACK", p384PubB64: parts[0], mlkemCtB64: parts[1], confirmTagB64: parts[2] };
        }
        case "K":
            return { type: "CHKEY2", payload: body };
        default:
            return null;
    }
}

export function isE2eeWireMessage(content: string): boolean {
    return parseWirePacket(content) !== null;
}

export function formatHelloPacket(p384PubB64: string, mlkemPubB64: string): string {
    return `[E2EE2:H:${p384PubB64}:${mlkemPubB64}]`;
}

export function formatAckPacket(p384PubB64: string, mlkemCtB64: string, confirmTagB64: string): string {
    return `[E2EE2:A:${p384PubB64}:${mlkemCtB64}:${confirmTagB64}]`;
}

/**
 * Generate a Hybrid Post-Quantum Identity: ECDH P-384 + ML-KEM-768 (FIPS 203).
 */
export async function generateHybridIdentity(): Promise<SerializedIdentityV2> {
    const ecdhPair = await crypto.subtle.generateKey(
        { name: "ECDH", namedCurve: "P-384" },
        true,
        ["deriveBits"]
    );
    const rawP384Pub = new Uint8Array(await crypto.subtle.exportKey("raw", ecdhPair.publicKey));
    const p384PrivateKeyJwk = await crypto.subtle.exportKey("jwk", ecdhPair.privateKey);

    const mlkemPair = ml_kem768.keygen();

    return {
        p384PublicKeyB64: bytesToBase64Url(rawP384Pub),
        p384PrivateKeyJwk,
        mlkemPublicKeyB64: bytesToBase64Url(mlkemPair.publicKey),
        mlkemSecretKeyB64: bytesToBase64Url(mlkemPair.secretKey),
        createdAt: Date.now()
    };
}

async function importP384PrivateKey(jwk: JsonWebKey): Promise<CryptoKey> {
    return crypto.subtle.importKey(
        "jwk",
        jwk,
        { name: "ECDH", namedCurve: "P-384" },
        false,
        ["deriveBits"]
    );
}

export async function importP384PublicKey(p384PubB64: string): Promise<CryptoKey> {
    const raw = base64UrlToBytes(p384PubB64);
    if (raw.length !== 97 || raw[0] !== 0x04) {
        throw new Error("Invalid ECDH P-384 public key");
    }
    return crypto.subtle.importKey(
        "raw",
        raw,
        { name: "ECDH", namedCurve: "P-384" },
        true,
        []
    );
}

export function validateMlkemPublicKey(mlkemPubB64: string): Uint8Array<ArrayBuffer> {
    const raw = base64UrlToBytes(mlkemPubB64);
    if (raw.length !== 1184) {
        throw new Error("Invalid ML-KEM-768 public key");
    }
    return raw;
}

export function validateMlkemCiphertext(mlkemCtB64: string): Uint8Array<ArrayBuffer> {
    const raw = base64UrlToBytes(mlkemCtB64);
    if (raw.length !== 1088) {
        throw new Error("Invalid ML-KEM-768 ciphertext");
    }
    return raw;
}

/**
 * Compute human-readable SHA-512 fingerprint for an identity (P-384 + ML-KEM-768).
 */
export async function computeIdentityFingerprint(p384PubB64: string, mlkemPubB64: string): Promise<string> {
    const data = textEncoder.encode(`id-v2:${p384PubB64}:${mlkemPubB64}`);
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-512", data));
    const hex = bytesToHex(hash.subarray(0, 10));
    return `${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}`;
}

/**
 * Compute symmetric 20-hex-char safety number from the hybrid session root key + both user IDs.
 * Identical on both sides; any MITM results in a completely different safety number.
 */
export async function computeSessionSafetyNumber(
    dmRootKeyB64: string,
    userIdA: string,
    userIdB: string
): Promise<string> {
    const sorted = [userIdA, userIdB].sort().join(":");
    const data = concatBytes(base64UrlToBytes(dmRootKeyB64), textEncoder.encode(`|safety-v2|${sorted}`));
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-512", data));
    const hex = bytesToHex(hash.subarray(0, 10));
    return `${hex.slice(0, 4)}-${hex.slice(4, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}`;
}

/**
 * Core hybrid combiner: ECDH-P384 (48 bytes) || ML-KEM-768 (32 bytes) -> HKDF-SHA512
 * bound to full handshake transcript -> (dmRootKey32, confirmTag32).
 */
async function combineHybridSecrets(params: {
    ecdhSharedBits: Uint8Array;
    mlkemSharedSecret: Uint8Array;
    initiatorUserId: string;
    responderUserId: string;
    initiatorP384PubB64: string;
    responderP384PubB64: string;
    initiatorMlkemPubB64: string;
    mlkemCtB64: string;
}): Promise<{ dmRootKeyB64: string; confirmTagB64: string; }> {
    const ikm = concatBytes(params.ecdhSharedBits, params.mlkemSharedSecret);

    const transcript = textEncoder.encode(
        [
            "vencord-e2ee-v2-hybrid-p384-mlkem768",
            params.initiatorUserId,
            params.responderUserId,
            params.initiatorP384PubB64,
            params.responderP384PubB64,
            params.initiatorMlkemPubB64,
            params.mlkemCtB64
        ].join("|")
    );
    const transcriptSalt = new Uint8Array(await crypto.subtle.digest("SHA-512", transcript));

    const hkdfKey = await crypto.subtle.importKey("raw", ikm, "HKDF", false, ["deriveBits"]);

    const derivedBits = new Uint8Array(
        await crypto.subtle.deriveBits(
            {
                name: "HKDF",
                hash: "SHA-512",
                salt: transcriptSalt,
                info: textEncoder.encode("vencord-e2ee-v2-root-and-confirm")
            },
            hkdfKey,
            512 // 32 bytes dmRootKey + 32 bytes confirmTag
        )
    );

    const dmRootKey = derivedBits.subarray(0, 32);
    const confirmTag = derivedBits.subarray(32, 64);

    return {
        dmRootKeyB64: bytesToBase64Url(dmRootKey),
        confirmTagB64: bytesToBase64Url(confirmTag)
    };
}

/**
 * Responder side (receives HELLO):
 * Runs ECDH-P384 + ML-KEM-768.encapsulate -> returns (dmRootKeyB64, ackPacket).
 */
export async function respondToHybridHello(params: {
    myIdentity: SerializedIdentityV2;
    myUserId: string;
    peerUserId: string;
    peerP384PubB64: string;
    peerMlkemPubB64: string;
}): Promise<{ dmRootKeyB64: string; ackPacket: string; safetyNumber: string; }> {
    const [myP384Priv, peerP384Pub] = await Promise.all([
        importP384PrivateKey(params.myIdentity.p384PrivateKeyJwk),
        importP384PublicKey(params.peerP384PubB64)
    ]);
    const peerMlkemPub = validateMlkemPublicKey(params.peerMlkemPubB64);

    const ecdhBits = new Uint8Array(
        await crypto.subtle.deriveBits({ name: "ECDH", public: peerP384Pub }, myP384Priv, 384)
    );
    const { cipherText, sharedSecret } = ml_kem768.encapsulate(peerMlkemPub);
    const mlkemCtB64 = bytesToBase64Url(cipherText);

    const { dmRootKeyB64, confirmTagB64 } = await combineHybridSecrets({
        ecdhSharedBits: ecdhBits,
        mlkemSharedSecret: sharedSecret,
        initiatorUserId: params.peerUserId,
        responderUserId: params.myUserId,
        initiatorP384PubB64: params.peerP384PubB64,
        responderP384PubB64: params.myIdentity.p384PublicKeyB64,
        initiatorMlkemPubB64: params.peerMlkemPubB64,
        mlkemCtB64
    });

    const safetyNumber = await computeSessionSafetyNumber(dmRootKeyB64, params.myUserId, params.peerUserId);
    const ackPacket = formatAckPacket(params.myIdentity.p384PublicKeyB64, mlkemCtB64, confirmTagB64);

    return { dmRootKeyB64, ackPacket, safetyNumber };
}

/**
 * Initiator side (receives ACK):
 * Runs ECDH-P384 + ML-KEM-768.decapsulate + constant-time confirmTag verification -> returns dmRootKeyB64.
 */
export async function completeHybridAck(params: {
    myIdentity: SerializedIdentityV2;
    myUserId: string;
    peerUserId: string;
    peerP384PubB64: string;
    mlkemCtB64: string;
    confirmTagB64: string;
}): Promise<{ dmRootKeyB64: string; safetyNumber: string; }> {
    const [myP384Priv, peerP384Pub] = await Promise.all([
        importP384PrivateKey(params.myIdentity.p384PrivateKeyJwk),
        importP384PublicKey(params.peerP384PubB64)
    ]);
    const mlkemCt = validateMlkemCiphertext(params.mlkemCtB64);
    const myMlkemSec = base64UrlToBytes(params.myIdentity.mlkemSecretKeyB64);

    const ecdhBits = new Uint8Array(
        await crypto.subtle.deriveBits({ name: "ECDH", public: peerP384Pub }, myP384Priv, 384)
    );
    const mlkemSharedSecret = ml_kem768.decapsulate(mlkemCt, myMlkemSec);

    const { dmRootKeyB64, confirmTagB64 } = await combineHybridSecrets({
        ecdhSharedBits: ecdhBits,
        mlkemSharedSecret,
        initiatorUserId: params.myUserId,
        responderUserId: params.peerUserId,
        initiatorP384PubB64: params.myIdentity.p384PublicKeyB64,
        responderP384PubB64: params.peerP384PubB64,
        initiatorMlkemPubB64: params.myIdentity.mlkemPublicKeyB64,
        mlkemCtB64: params.mlkemCtB64
    });

    const expectedTag = base64UrlToBytes(confirmTagB64);
    const receivedTag = base64UrlToBytes(params.confirmTagB64);
    if (!constantTimeEqual(expectedTag, receivedTag)) {
        throw new Error("Hybrid PQ key confirmation failed (possible MITM or stale handshake)");
    }

    const safetyNumber = await computeSessionSafetyNumber(dmRootKeyB64, params.myUserId, params.peerUserId);
    return { dmRootKeyB64, safetyNumber };
}

/**
 * Derive a unique per-message AES-256-GCM key from a 256-bit root key + 256-bit random message salt.
 */
async function derivePerMessageAesKey(
    rootKeyB64: string,
    msgSalt: Uint8Array<ArrayBuffer>,
    contextInfo: string
): Promise<CryptoKey> {
    const rootBytes = base64UrlToBytes(rootKeyB64);
    if (rootBytes.length !== 32) {
        throw new Error("Root key must be 256 bits (32 bytes)");
    }
    const hkdfKey = await crypto.subtle.importKey("raw", rootBytes, "HKDF", false, ["deriveKey"]);
    return crypto.subtle.deriveKey(
        {
            name: "HKDF",
            hash: "SHA-512",
            salt: msgSalt,
            info: textEncoder.encode(contextInfo)
        },
        hkdfKey,
        { name: "AES-GCM", length: 256 },
        false,
        ["encrypt", "decrypt"]
    );
}

/**
 * Encrypt with per-message HKDF-SHA512 key derivation + 32-byte padded AES-256-GCM.
 * Wire payload: base64url(salt32 || iv12 || ciphertext+tag16).
 */
async function encryptWithPerMessageKey(
    rootKeyB64: string,
    plaintext: string,
    scope: "dm" | "ch" | "chkey",
    channelId: string,
    authorId: string
): Promise<string> {
    const msgSalt = new Uint8Array(new ArrayBuffer(32));
    const iv = new Uint8Array(new ArrayBuffer(12));
    crypto.getRandomValues(msgSalt);
    crypto.getRandomValues(iv);

    const contextInfo = `vencord-e2ee-v2-msg:${scope}:${channelId}:${authorId}`;
    const msgKey = await derivePerMessageAesKey(rootKeyB64, msgSalt, contextInfo);
    const aad = textEncoder.encode(`v2:${scope}:${channelId}:${authorId}:${bytesToBase64Url(msgSalt)}`);
    const padded = padPlaintext(plaintext);

    const cipherBuf = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        msgKey,
        padded
    );

    return bytesToBase64Url(concatBytes(msgSalt, iv, new Uint8Array(cipherBuf)));
}

async function decryptWithPerMessageKey(
    rootKeyB64: string,
    payloadB64: string,
    scope: "dm" | "ch" | "chkey",
    channelId: string,
    authorId: string
): Promise<string> {
    const combined = base64UrlToBytes(payloadB64);
    if (combined.length < 32 + 12 + 16 + 2) {
        throw new Error("Ciphertext is too short");
    }
    const msgSalt = new Uint8Array(combined.buffer.slice(0, 32));
    const iv = new Uint8Array(combined.buffer.slice(32, 44));
    const ciphertext = new Uint8Array(combined.buffer.slice(44));

    const contextInfo = `vencord-e2ee-v2-msg:${scope}:${channelId}:${authorId}`;
    const msgKey = await derivePerMessageAesKey(rootKeyB64, msgSalt, contextInfo);
    const aad = textEncoder.encode(`v2:${scope}:${channelId}:${authorId}:${bytesToBase64Url(msgSalt)}`);

    const plainBuf = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        msgKey,
        ciphertext
    );
    return unpadPlaintext(new Uint8Array(plainBuf));
}

export async function encryptDmMessage(
    dmRootKeyB64: string,
    plaintext: string,
    channelId: string,
    authorId: string
): Promise<string> {
    const payload = await encryptWithPerMessageKey(dmRootKeyB64, plaintext, "dm", channelId, authorId);
    return `[E2EE2:D:${payload}]`;
}

export async function decryptDmMessage(
    dmRootKeyB64: string,
    payloadB64: string,
    channelId: string,
    authorId: string
): Promise<string> {
    return decryptWithPerMessageKey(dmRootKeyB64, payloadB64, "dm", channelId, authorId);
}

/**
 * Generate a random 256-bit post-quantum-safe channel root key.
 */
export function generateRandomChannelKeyB64(): string {
    const raw = new Uint8Array(new ArrayBuffer(32));
    crypto.getRandomValues(raw);
    return bytesToBase64Url(raw);
}

/**
 * Derive a deterministic 256-bit channel key from a shared passphrase via PBKDF2-SHA512 (600,000 iterations).
 */
export async function deriveChannelKeyFromPassphrase(passphrase: string, channelId: string): Promise<string> {
    const baseKey = await crypto.subtle.importKey(
        "raw",
        textEncoder.encode(passphrase),
        "PBKDF2",
        false,
        ["deriveBits"]
    );

    const derived = await crypto.subtle.deriveBits(
        {
            name: "PBKDF2",
            hash: "SHA-512",
            salt: textEncoder.encode(`vencord-e2ee-v2-chan:${channelId}`),
            iterations: PBKDF2_ITERATIONS
        },
        baseKey,
        256
    );

    return bytesToBase64Url(new Uint8Array(derived));
}

export async function computeChannelKeyId(keyB64: string): Promise<string> {
    const raw = base64UrlToBytes(keyB64);
    const hash = new Uint8Array(await crypto.subtle.digest("SHA-512", raw));
    return bytesToHex(hash.subarray(0, 4));
}

export async function encryptChannelMessage(
    channelKeyB64: string,
    keyId: string,
    plaintext: string,
    channelId: string,
    authorId: string
): Promise<string> {
    const payload = await encryptWithPerMessageKey(channelKeyB64, plaintext, "ch", channelId, authorId);
    return `[E2EE2:C:${keyId}:${payload}]`;
}

export async function decryptChannelMessage(
    channelKeyB64: string,
    payloadB64: string,
    channelId: string,
    authorId: string
): Promise<string> {
    return decryptWithPerMessageKey(channelKeyB64, payloadB64, "ch", channelId, authorId);
}

/**
 * Share a channel key over a Hybrid-PQ 1:1 DM session.
 */
export async function encryptChannelKeyInvite(
    dmRootKeyB64: string,
    invite: ChannelKeyInvitePayload,
    dmChannelId: string,
    authorId: string
): Promise<string> {
    const payload = await encryptWithPerMessageKey(
        dmRootKeyB64,
        JSON.stringify(invite),
        "chkey",
        dmChannelId,
        authorId
    );
    return `[E2EE2:K:${payload}]`;
}

export async function decryptChannelKeyInvite(
    dmRootKeyB64: string,
    payloadB64: string,
    dmChannelId: string,
    authorId: string
): Promise<ChannelKeyInvitePayload> {
    const json = await decryptWithPerMessageKey(dmRootKeyB64, payloadB64, "chkey", dmChannelId, authorId);
    const parsed = JSON.parse(json) as ChannelKeyInvitePayload;
    if (!parsed?.channelId || !parsed?.keyB64) {
        throw new Error("Invalid channel key invite");
    }
    return parsed;
}

export function formatChannelInviteToken(channelId: string, keyB64: string): string {
    return `e2ee2-chan:${channelId}:${keyB64}`;
}

export function parseChannelInviteToken(token: string): { channelId: string; keyB64: string; } | null {
    const trimmed = token.trim();
    const parts = trimmed.split(":");
    if (parts.length !== 3 || parts[0] !== "e2ee2-chan") return null;
    if (!/^\d{15,22}$/.test(parts[1])) return null;
    try {
        const bytes = base64UrlToBytes(parts[2]);
        if (bytes.length !== 32) return null;
    } catch {
        return null;
    }
    return { channelId: parts[1], keyB64: parts[2] };
}

/* -------------------------------------------------------------------------- */
/* Binary File / Image / GIF / Video Post-Quantum Encryption (.e2ee.bin)      */
/* -------------------------------------------------------------------------- */

export const E2EE_FILE_EXT = ".e2ee.bin";
const FILE_MAGIC = new Uint8Array([0x45, 0x32, 0x45, 0x45, 0x32, 0x46]); // "E2EE2F"
const FILE_HEADER_LEN = 6 + 1 + 4 + 32 + 12; // magic(6) + scope(1) + keyId(4) + salt(32) + iv(12) = 55 bytes

export interface DecryptedFilePayload {
    name: string;
    mimeType: string;
    bytes: Uint8Array<ArrayBuffer>;
}

export interface EncryptedFileHeader {
    scope: "dm" | "channel";
    keyIdHex: string;
}

export function isEncryptedAttachmentName(filename: string | undefined): boolean {
    return Boolean(filename && filename.toLowerCase().endsWith(E2EE_FILE_EXT));
}

export function makeOpaqueEncryptedFilename(): string {
    const rand = new Uint8Array(6);
    crypto.getRandomValues(rand);
    return `e2ee_${bytesToHex(rand).toLowerCase()}${E2EE_FILE_EXT}`;
}

function hexTo4Bytes(hex8: string): Uint8Array<ArrayBuffer> {
    const out = new Uint8Array(new ArrayBuffer(4));
    for (let i = 0; i < 4; i++) {
        out[i] = parseInt(hex8.slice(i * 2, i * 2 + 2), 16) || 0;
    }
    return out;
}

export function inspectEncryptedFileHeader(data: Uint8Array): EncryptedFileHeader | null {
    if (data.length < FILE_HEADER_LEN + 16) return null;
    for (let i = 0; i < FILE_MAGIC.length; i++) {
        if (data[i] !== FILE_MAGIC[i]) return null;
    }
    const scopeByte = data[6];
    if (scopeByte !== 1 && scopeByte !== 2) return null;
    const keyIdHex = bytesToHex(data.subarray(7, 11));
    return {
        scope: scopeByte === 1 ? "dm" : "channel",
        keyIdHex
    };
}

/**
 * Encrypt any binary file (image, GIF, video, audio, document) with a per-file
 * HKDF-SHA512 derived AES-256-GCM key, hiding original filename, MIME type, and exact size.
 */
export async function encryptFileAttachment(params: {
    rootKeyB64: string;
    scope: "dm" | "channel";
    keyIdHex?: string;
    channelId: string;
    authorId: string;
    filename: string;
    mimeType: string;
    fileBytes: Uint8Array;
}): Promise<Uint8Array<ArrayBuffer>> {
    const msgSalt = new Uint8Array(new ArrayBuffer(32));
    const iv = new Uint8Array(new ArrayBuffer(12));
    crypto.getRandomValues(msgSalt);
    crypto.getRandomValues(iv);

    const metaBytes = textEncoder.encode(JSON.stringify({
        n: params.filename || "file",
        m: params.mimeType || "application/octet-stream",
        s: params.fileBytes.length
    }));

    // Build inner plaintext: [uint32_be(metaLen) || metaBytes || fileBytes || randomPad(0..31)]
    const rawLen = 4 + metaBytes.length + params.fileBytes.length;
    const paddedLen = Math.ceil(rawLen / PADDING_BLOCK_SIZE) * PADDING_BLOCK_SIZE;
    const inner = new Uint8Array(new ArrayBuffer(paddedLen));
    const view = new DataView(inner.buffer);
    view.setUint32(0, metaBytes.length, false);
    inner.set(metaBytes, 4);
    inner.set(params.fileBytes, 4 + metaBytes.length);
    if (paddedLen > rawLen) {
        const pad = new Uint8Array(paddedLen - rawLen);
        crypto.getRandomValues(pad);
        inner.set(pad, rawLen);
    }

    const contextInfo = `vencord-e2ee-v2-file:${params.scope}:${params.channelId}:${params.authorId}`;
    const fileKey = await derivePerMessageAesKey(params.rootKeyB64, msgSalt, contextInfo);
    const aad = textEncoder.encode(`v2:file:${params.scope}:${params.channelId}:${params.authorId}:${bytesToBase64Url(msgSalt)}`);

    const cipherBuf = await crypto.subtle.encrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        fileKey,
        inner
    );

    const scopeArr = new Uint8Array([params.scope === "dm" ? 1 : 2]);
    const keyIdArr = params.scope === "channel" && params.keyIdHex
        ? hexTo4Bytes(params.keyIdHex)
        : new Uint8Array(4);

    return concatBytes(FILE_MAGIC, scopeArr, keyIdArr, msgSalt, iv, new Uint8Array(cipherBuf));
}

export async function decryptFileAttachment(params: {
    rootKeyB64: string;
    channelId: string;
    authorId: string;
    encryptedBytes: Uint8Array;
}): Promise<DecryptedFilePayload> {
    const header = inspectEncryptedFileHeader(params.encryptedBytes);
    if (!header) {
        throw new Error("Invalid encrypted file header");
    }

    const msgSalt = new Uint8Array(new ArrayBuffer(32));
    msgSalt.set(params.encryptedBytes.subarray(11, 43));

    const iv = new Uint8Array(new ArrayBuffer(12));
    iv.set(params.encryptedBytes.subarray(43, 55));

    const ctLen = params.encryptedBytes.length - 55;
    const ciphertext = new Uint8Array(new ArrayBuffer(ctLen));
    ciphertext.set(params.encryptedBytes.subarray(55));

    const contextInfo = `vencord-e2ee-v2-file:${header.scope}:${params.channelId}:${params.authorId}`;
    const fileKey = await derivePerMessageAesKey(params.rootKeyB64, msgSalt, contextInfo);
    const aad = textEncoder.encode(`v2:file:${header.scope}:${params.channelId}:${params.authorId}:${bytesToBase64Url(msgSalt)}`);

    const plainBuf = await crypto.subtle.decrypt(
        { name: "AES-GCM", iv, additionalData: aad },
        fileKey,
        ciphertext
    );

    const inner = new Uint8Array(plainBuf);
    if (inner.length < 4) throw new Error("Corrupted file payload");

    const view = new DataView(inner.buffer, inner.byteOffset, inner.byteLength);
    const metaLen = view.getUint32(0, false);
    if (4 + metaLen > inner.length) throw new Error("Corrupted file metadata");

    const meta = JSON.parse(textDecoder.decode(inner.subarray(4, 4 + metaLen))) as {
        n: string;
        m: string;
        s: number;
    };

    const fileStart = 4 + metaLen;
    const fileEnd = fileStart + meta.s;
    if (fileEnd > inner.length) throw new Error("Corrupted file length");

    const fileBytes = new Uint8Array(new ArrayBuffer(meta.s));
    fileBytes.set(inner.subarray(fileStart, fileEnd));

    return {
        name: meta.n || "decrypted_file",
        mimeType: meta.m || "application/octet-stream",
        bytes: fileBytes
    };
}
