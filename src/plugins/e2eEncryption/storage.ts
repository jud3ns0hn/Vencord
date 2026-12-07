/*
 * Vencord Userplugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * Persistent state via @api/DataStore + reactive React hook + key rotation history.
 */

import * as DataStore from "@api/DataStore";
import { Logger } from "@utils/Logger";
import { useEffect, useState } from "@webpack/common";

import {
    computeChannelKeyId,
    generateHybridIdentity,
    SerializedIdentityV2
} from "./crypto";

const logger = new Logger("E2EEncryption", "#23a55a");
const DATASTORE_KEY = "Vencord_E2EEncryption_PQ_State_v2";

export interface PeerSessionRecord {
    userId: string;
    username?: string;
    peerP384PubB64: string;
    /** 256-bit Hybrid PQ root key derived from ECDH P-384 + ML-KEM-768 */
    dmRootKeyB64: string;
    /** Symmetric safety number (identical on both sides) */
    safetyNumber: string;
    updatedAt: number;
    /** Previous session root keys so rotating/re-handshaking keeps old messages readable */
    previousRootKeys?: string[];
    /** Optional per-peer override: true = force on, false = force off, undefined = follow autoEncryptKnownPeers */
    encryptionOverride?: boolean;
}

export interface ChannelKeyRecord {
    channelId: string;
    channelName?: string;
    keyB64: string;
    keyId: string;
    /** Map of old keyId -> keyB64 so key rotation doesn't break old message history */
    previousKeys?: Record<string, string>;
    enabled: boolean;
    updatedAt: number;
}

export interface E2eePersistedStateV2 {
    version: 2;
    identity: SerializedIdentityV2 | null;
    peers: Record<string, PeerSessionRecord>;
    channels: Record<string, ChannelKeyRecord>;
}

const DEFAULT_STATE: E2eePersistedStateV2 = {
    version: 2,
    identity: null,
    peers: {},
    channels: {}
};

let state: E2eePersistedStateV2 = structuredClone(DEFAULT_STATE);
let initialized = false;
let initPromise: Promise<void> | null = null;
const listeners = new Set<() => void>();

function notify() {
    for (const listener of listeners) {
        try {
            listener();
        } catch (err) {
            logger.error("State listener error", err);
        }
    }
}

async function persist() {
    try {
        await DataStore.set(DATASTORE_KEY, state);
    } catch (err) {
        logger.error("Failed to persist E2EE PQ state", err);
    }
}

export async function initStorage(): Promise<void> {
    if (initialized) return;
    if (initPromise) return initPromise;

    initPromise = (async () => {
        try {
            const saved = await DataStore.get<E2eePersistedStateV2>(DATASTORE_KEY);
            if (saved && saved.version === 2) {
                state = {
                    version: 2,
                    identity: saved.identity ?? null,
                    peers: saved.peers ?? {},
                    channels: saved.channels ?? {}
                };
            }
            if (!state.identity) {
                state.identity = await generateHybridIdentity();
                await persist();
                logger.info("Generated new Hybrid Post-Quantum identity (ECDH P-384 + ML-KEM-768).");
            }
            initialized = true;
            notify();
        } catch (err) {
            logger.error("Failed to initialize E2EE PQ storage", err);
        } finally {
            initPromise = null;
        }
    })();

    return initPromise;
}

export function getE2eeState(): E2eePersistedStateV2 {
    return state;
}

export function subscribeE2eeState(listener: () => void): () => void {
    listeners.add(listener);
    return () => listeners.delete(listener);
}

export function useE2eeState(): E2eePersistedStateV2 {
    const [, setTick] = useState(0);
    useEffect(() => subscribeE2eeState(() => setTick(t => t + 1)), []);
    return state;
}

export async function getOrCreateIdentity(): Promise<SerializedIdentityV2> {
    await initStorage();
    if (!state.identity) {
        state.identity = await generateHybridIdentity();
        await persist();
        notify();
    }
    return state.identity;
}

export async function regenerateIdentity(): Promise<SerializedIdentityV2> {
    state.identity = await generateHybridIdentity();
    await persist();
    notify();
    return state.identity;
}

export function getPeer(userId: string): PeerSessionRecord | undefined {
    return state.peers[userId];
}

export async function upsertPeerSession(params: {
    userId: string;
    username?: string;
    peerP384PubB64: string;
    dmRootKeyB64: string;
    safetyNumber: string;
    allowKeyChange: boolean;
}): Promise<{ status: "added" | "unchanged" | "updated" | "rejected_key_change"; peer: PeerSessionRecord; }> {
    await initStorage();
    const existing = state.peers[params.userId];

    if (existing) {
        if (existing.dmRootKeyB64 === params.dmRootKeyB64) {
            if (params.username && existing.username !== params.username) {
                existing.username = params.username;
                await persist();
                notify();
            }
            return { status: "unchanged", peer: existing };
        }
        // Strict TOFU check when peer's P-384 identity key changed
        if (existing.peerP384PubB64 !== params.peerP384PubB64 && !params.allowKeyChange) {
            return { status: "rejected_key_change", peer: existing };
        }
    }

    const previousRootKeys = existing
        ? Array.from(new Set([existing.dmRootKeyB64, ...(existing.previousRootKeys ?? [])])).slice(0, 10)
        : [];

    const record: PeerSessionRecord = {
        userId: params.userId,
        username: params.username ?? existing?.username,
        peerP384PubB64: params.peerP384PubB64,
        dmRootKeyB64: params.dmRootKeyB64,
        safetyNumber: params.safetyNumber,
        updatedAt: Date.now(),
        previousRootKeys,
        encryptionOverride: existing?.encryptionOverride
    };

    state.peers[params.userId] = record;
    await persist();
    notify();
    return { status: existing ? "updated" : "added", peer: record };
}

export async function setPeerEncryptionOverride(userId: string, enabled: boolean | undefined): Promise<void> {
    const peer = state.peers[userId];
    if (!peer) return;
    peer.encryptionOverride = enabled;
    await persist();
    notify();
}

export async function removePeer(userId: string): Promise<void> {
    delete state.peers[userId];
    await persist();
    notify();
}

export function isDmEncryptionActive(peerUserId: string, autoEncryptKnownPeers: boolean): boolean {
    const peer = state.peers[peerUserId];
    if (!peer) return false;
    if (peer.encryptionOverride !== undefined) return peer.encryptionOverride;
    return autoEncryptKnownPeers;
}

export function getPeerCandidateRootKeys(peerUserId: string): string[] {
    const peer = state.peers[peerUserId];
    if (!peer) return [];
    return [peer.dmRootKeyB64, ...(peer.previousRootKeys ?? [])];
}

export function getChannelRecord(channelId: string): ChannelKeyRecord | undefined {
    return state.channels[channelId];
}

export function isChannelEncryptionActive(channelId: string): boolean {
    return Boolean(state.channels[channelId]?.enabled);
}

export async function upsertChannelKey(
    channelId: string,
    keyB64: string,
    options?: { channelName?: string; enabled?: boolean; }
): Promise<ChannelKeyRecord> {
    await initStorage();
    const keyId = await computeChannelKeyId(keyB64);
    const existing = state.channels[channelId];

    const previousKeys: Record<string, string> = { ...(existing?.previousKeys ?? {}) };
    if (existing && existing.keyId !== keyId) {
        previousKeys[existing.keyId] = existing.keyB64;
    }

    const record: ChannelKeyRecord = {
        channelId,
        channelName: options?.channelName ?? existing?.channelName,
        keyB64,
        keyId,
        previousKeys,
        enabled: options?.enabled ?? existing?.enabled ?? true,
        updatedAt: Date.now()
    };

    state.channels[channelId] = record;
    await persist();
    notify();
    return record;
}

export function resolveChannelKeyById(channelId: string, keyId: string): string | null {
    const rec = state.channels[channelId];
    if (!rec) return null;
    if (rec.keyId === keyId) return rec.keyB64;
    return rec.previousKeys?.[keyId] ?? null;
}

export async function setChannelEnabled(channelId: string, enabled: boolean): Promise<void> {
    const record = state.channels[channelId];
    if (!record) return;
    record.enabled = enabled;
    await persist();
    notify();
}

export async function removeChannelKey(channelId: string): Promise<void> {
    delete state.channels[channelId];
    await persist();
    notify();
}

export function exportBackupJson(): string {
    return JSON.stringify(state, null, 2);
}

export async function importBackupJson(json: string): Promise<{ peers: number; channels: number; }> {
    const parsed = JSON.parse(json) as Partial<E2eePersistedStateV2>;
    if (
        parsed.version !== 2
        || !parsed.identity?.p384PublicKeyB64
        || !parsed.identity?.p384PrivateKeyJwk
        || !parsed.identity?.mlkemPublicKeyB64
        || !parsed.identity?.mlkemSecretKeyB64
    ) {
        throw new Error("Ungültiges E2EE-v2-Backup-Format");
    }

    state = {
        version: 2,
        identity: parsed.identity,
        peers: parsed.peers ?? {},
        channels: parsed.channels ?? {}
    };
    await persist();
    notify();

    return {
        peers: Object.keys(state.peers).length,
        channels: Object.keys(state.channels).length
    };
}
