/*
 * Vencord Userplugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * Handshake orchestration (ECDH P-384 + ML-KEM-768), DM/Channel detection, and encrypted channel key sharing.
 */

import { sendMessage } from "@utils/discord";
import { Logger } from "@utils/Logger";
import { Channel, Message } from "@vencord/discord-types";
import { ChannelStore, showToast, UserStore } from "@webpack/common";

import {
    completeHybridAck,
    encryptChannelKeyInvite,
    formatHelloPacket,
    parseWirePacket,
    respondToHybridHello
} from "./crypto";
import { settings } from "./settings";
import {
    getChannelRecord,
    getOrCreateIdentity,
    getPeer,
    isChannelEncryptionActive,
    isDmEncryptionActive,
    upsertPeerSession
} from "./storage";

const logger = new Logger("E2EEncryption", "#23a55a");
const processedHandshakeMsgIds = new Set<string>();
const lastAckSentByChannel = new Map<string, number>();

export function showE2eeToast(text: string, variant?: "success" | "critical") {
    if (!settings.store.showStatusToasts) return;
    showToast(variant ? { text, variant } : { text });
}

export function isDmChannel(channel: Channel | null | undefined): boolean {
    return Boolean(channel && channel.type === 1);
}

export function getDmPeerId(channel: Channel | null | undefined): string | null {
    if (!channel || channel.type !== 1) return null;
    if (typeof (channel as any).getRecipientId === "function") {
        const rid = (channel as any).getRecipientId();
        if (rid) return rid;
    }
    const me = UserStore.getCurrentUser()?.id;
    const recipients: string[] = (channel as any).recipients ?? (channel as any).rawRecipients?.map((u: any) => u.id) ?? [];
    return recipients.find(id => id !== me) ?? recipients[0] ?? null;
}

export function isEncryptionActiveForChannel(channel: Channel | null | undefined): boolean {
    if (!channel) return false;
    if (isDmChannel(channel)) {
        const peerId = getDmPeerId(channel);
        if (!peerId) return false;
        return isDmEncryptionActive(peerId, settings.store.autoEncryptKnownPeers);
    }
    return isChannelEncryptionActive(channel.id);
}

/**
 * Send a Hybrid-PQ HELLO packet (ECDH P-384 + ML-KEM-768 public keys) in a 1:1 DM.
 */
export async function sendHandshake(channelId: string): Promise<void> {
    const identity = await getOrCreateIdentity();
    const packet = formatHelloPacket(identity.p384PublicKeyB64, identity.mlkemPublicKeyB64);
    await sendMessage(channelId, { content: packet });
}

/**
 * Share an existing channel's 256-bit key with a peer over their Hybrid-PQ 1:1 DM session.
 */
export async function shareChannelKeyWithPeerInDm(dmChannelId: string, targetChannelId: string): Promise<void> {
    const dmChannel = ChannelStore.getChannel(dmChannelId);
    const peerId = getDmPeerId(dmChannel);
    const myId = UserStore.getCurrentUser()?.id;

    if (!dmChannel || !peerId || !myId) {
        throw new Error("Bitte öffne eine 1:1 DM mit einem bekannten E2EE-Kontakt.");
    }

    const peer = getPeer(peerId);
    if (!peer) {
        throw new Error("Für diesen Kontakt existiert noch keine Hybrid-PQ-Sitzung. Starte zuerst einen Handshake.");
    }

    const channelRecord = getChannelRecord(targetChannelId);
    if (!channelRecord) {
        throw new Error("Für den ausgewählten Channel existiert kein Schlüssel.");
    }

    const targetChannel = ChannelStore.getChannel(targetChannelId);
    const wire = await encryptChannelKeyInvite(
        peer.dmRootKeyB64,
        {
            channelId: targetChannelId,
            channelName: targetChannel?.name || channelRecord.channelName,
            keyB64: channelRecord.keyB64
        },
        dmChannelId,
        myId
    );

    await sendMessage(dmChannelId, { content: wire });
}

export interface HandshakeProcessResult {
    status: "ignored" | "added" | "unchanged" | "updated" | "rejected_key_change" | "invalid";
    safetyNumber?: string;
    pendingSession?: {
        userId: string;
        username?: string;
        peerP384PubB64: string;
        dmRootKeyB64: string;
        safetyNumber: string;
        ackPacket?: string;
    };
}

/**
 * Process an incoming Hybrid-PQ HELLO or ACK packet.
 * - On HELLO: encapsulates ML-KEM-768 + ECDH P-384, stores session, and auto-sends ACK on live events.
 * - On ACK: decapsulates ML-KEM-768 + ECDH P-384, verifies confirmTag in constant time, and stores session.
 */
export async function processHandshakeMessage(
    message: Pick<Message, "id" | "channel_id" | "content" | "author">,
    isLiveEvent: boolean,
    forceAcceptKeyChange = false
): Promise<HandshakeProcessResult> {
    const packet = parseWirePacket(message.content);
    if (!packet || (packet.type !== "HELLO" && packet.type !== "ACK")) {
        return { status: "ignored" };
    }

    const myId = UserStore.getCurrentUser()?.id;
    const authorId = message.author?.id;
    if (!authorId || !myId || authorId === myId) {
        return { status: "ignored" };
    }

    const channel = ChannelStore.getChannel(message.channel_id);
    if (!isDmChannel(channel)) {
        return { status: "ignored" };
    }

    if (!forceAcceptKeyChange && processedHandshakeMsgIds.has(message.id)) {
        return { status: "unchanged" };
    }

    const myIdentity = await getOrCreateIdentity();
    const authorName = (message.author as any)?.globalName || message.author?.username;
    const allowKeyChange = forceAcceptKeyChange || settings.store.autoAcceptKeyUpdates;

    try {
        if (packet.type === "HELLO") {
            const existing = getPeer(authorId);
            // If we already have a session with this exact P-384 key and this is just scrolling old history, skip re-encapsulating
            if (!isLiveEvent && !forceAcceptKeyChange && existing && existing.peerP384PubB64 === packet.p384PubB64) {
                processedHandshakeMsgIds.add(message.id);
                return { status: "unchanged", safetyNumber: existing.safetyNumber };
            }

            const { dmRootKeyB64, ackPacket, safetyNumber } = await respondToHybridHello({
                myIdentity,
                myUserId: myId,
                peerUserId: authorId,
                peerP384PubB64: packet.p384PubB64,
                peerMlkemPubB64: packet.mlkemPubB64
            });

            const res = await upsertPeerSession({
                userId: authorId,
                username: authorName,
                peerP384PubB64: packet.p384PubB64,
                dmRootKeyB64,
                safetyNumber,
                allowKeyChange
            });

            if (res.status === "rejected_key_change") {
                if (isLiveEvent) {
                    showE2eeToast(
                        `⚠️ ${authorName || "Kontakt"} hat eine neue PQ-Identität gesendet! Bitte manuell prüfen.`,
                        "critical"
                    );
                }
                return {
                    status: "rejected_key_change",
                    safetyNumber,
                    pendingSession: {
                        userId: authorId,
                        username: authorName,
                        peerP384PubB64: packet.p384PubB64,
                        dmRootKeyB64,
                        safetyNumber,
                        ackPacket
                    }
                };
            }

            processedHandshakeMsgIds.add(message.id);

            if ((isLiveEvent || forceAcceptKeyChange) && settings.store.autoRespondHandshake) {
                const lastAck = lastAckSentByChannel.get(message.channel_id) ?? 0;
                if (forceAcceptKeyChange || Date.now() - lastAck > 10_000) {
                    lastAckSentByChannel.set(message.channel_id, Date.now());
                    await sendMessage(message.channel_id, { content: ackPacket });
                }
            }

            if (isLiveEvent || forceAcceptKeyChange) {
                showE2eeToast(
                    `🛡️ Post-Quantum E2EE mit ${authorName || "Kontakt"} aktiv (${safetyNumber.slice(0, 9)}…)`,
                    "success"
                );
            }

            return { status: res.status, safetyNumber };
        }

        // packet.type === "ACK"
        const { dmRootKeyB64, safetyNumber } = await completeHybridAck({
            myIdentity,
            myUserId: myId,
            peerUserId: authorId,
            peerP384PubB64: packet.p384PubB64,
            mlkemCtB64: packet.mlkemCtB64,
            confirmTagB64: packet.confirmTagB64
        });

        const res = await upsertPeerSession({
            userId: authorId,
            username: authorName,
            peerP384PubB64: packet.p384PubB64,
            dmRootKeyB64,
            safetyNumber,
            allowKeyChange
        });

        if (res.status === "rejected_key_change") {
            if (isLiveEvent) {
                showE2eeToast(
                    `⚠️ ${authorName || "Kontakt"} hat eine neue PQ-Identität im ACK gesendet! Bitte manuell prüfen.`,
                    "critical"
                );
            }
            return {
                status: "rejected_key_change",
                safetyNumber,
                pendingSession: {
                    userId: authorId,
                    username: authorName,
                    peerP384PubB64: packet.p384PubB64,
                    dmRootKeyB64,
                    safetyNumber
                }
            };
        }

        processedHandshakeMsgIds.add(message.id);

        if (isLiveEvent && (res.status === "added" || res.status === "updated")) {
            showE2eeToast(
                `🛡️ Post-Quantum E2EE mit ${authorName || "Kontakt"} bestätigt (${safetyNumber.slice(0, 9)}…)`,
                "success"
            );
        }

        return { status: res.status, safetyNumber };
    } catch (err) {
        logger.debug("Handshake processing failed (likely old identity or invalid packet):", err);
        return { status: "invalid" };
    }
}
