/*
 * Vencord Userplugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * End-to-End Encrypted messaging with Hybrid Post-Quantum security:
 * - 1:1 DMs: ECDH P-384 + ML-KEM-768 (NIST FIPS 203) -> HKDF-SHA512 -> Per-Message AES-256-GCM
 * - Selected Discord Channels: 256-bit random key or PBKDF2-SHA512 (600,000 iterations) -> Per-Message AES-256-GCM
 */

import "./styles.css";

import { ApplicationCommandInputType, sendBotMessage } from "@api/Commands";
import { findGroupChildrenByChildId, NavContextMenuPatchCallback } from "@api/ContextMenu";
import { Logger } from "@utils/Logger";
import definePlugin from "@utils/types";
import { Channel, Message, User } from "@vencord/discord-types";
import { ChannelStore, Menu, UserStore } from "@webpack/common";

import { E2eeChatBarButton } from "./components/ChatBarLockButton";
import { DecryptedAccessory } from "./components/DecryptedAccessory";
import { openE2eeModal } from "./components/E2eeModal";
import { LockIcon } from "./components/Icons";
import {
    encryptChannelMessage,
    encryptDmMessage,
    isE2eeWireMessage
} from "./crypto";
import {
    getDmPeerId,
    isDmChannel,
    isEncryptionActiveForChannel,
    processHandshakeMessage,
    sendHandshake,
    showE2eeToast
} from "./protocol";
import { settings } from "./settings";
import {
    getChannelRecord,
    getPeer,
    initStorage,
    isChannelEncryptionActive,
    isDmEncryptionActive,
    setChannelEnabled,
    setPeerEncryptionOverride
} from "./storage";

const logger = new Logger("E2EEncryption", "#23a55a");
const DISCORD_MAX_MESSAGE_LENGTH = 2000;

async function encryptOutgoingText(channelId: string, plaintext: string): Promise<string | null> {
    if (!plaintext || isE2eeWireMessage(plaintext)) return null;

    const channel = ChannelStore.getChannel(channelId);
    if (!channel || !isEncryptionActiveForChannel(channel)) return null;

    const myId = UserStore.getCurrentUser()?.id;
    if (!myId) return null;

    if (isDmChannel(channel)) {
        const peerId = getDmPeerId(channel);
        if (!peerId) return null;
        const peer = getPeer(peerId);
        if (!peer) return null;
        return encryptDmMessage(peer.dmRootKeyB64, plaintext, channelId, myId);
    }

    const record = getChannelRecord(channelId);
    if (!record || !record.enabled) return null;
    return encryptChannelMessage(record.keyB64, record.keyId, plaintext, channelId, myId);
}

const channelContextPatch: NavContextMenuPatchCallback = (children, { channel }: { channel?: Channel; }) => {
    if (!channel) return;
    const isDm = isDmChannel(channel);
    const active = isEncryptionActiveForChannel(channel);
    const hasChannelKey = !isDm && Boolean(getChannelRecord(channel.id));

    const group = findGroupChildrenByChildId("mark-channel-read", children)
        ?? findGroupChildrenByChildId("mute-channel", children)
        ?? children;

    group.push(
        <Menu.MenuSeparator key="vc-e2ee-sep" />,
        <Menu.MenuItem
            id="vc-e2ee-channel-config"
            label={active ? "Post-Quantum E2EE (Aktiv)" : "Post-Quantum E2EE konfigurieren"}
            icon={LockIcon}
            action={() => openE2eeModal(channel)}
        />,
        hasChannelKey ? (
            <Menu.MenuItem
                id="vc-e2ee-channel-toggle"
                label={active ? "E2EE für Channel pausieren" : "E2EE für Channel aktivieren"}
                action={async () => {
                    await setChannelEnabled(channel.id, !active);
                    showE2eeToast(
                        !active
                            ? `🛡️ E2EE für #${channel.name || "Channel"} aktiviert`
                            : `🔓 E2EE für #${channel.name || "Channel"} pausiert`
                    );
                }}
            />
        ) : null
    );
};

const userContextPatch: NavContextMenuPatchCallback = (children, { user }: { user?: User; }) => {
    if (!user) return;
    const me = UserStore.getCurrentUser();
    if (!me || user.id === me.id) return;

    const peer = getPeer(user.id);
    const dmChannelId = ChannelStore.getDMFromUserId?.(user.id);
    const dmChannel = dmChannelId ? ChannelStore.getChannel(dmChannelId) : undefined;

    children.push(
        <Menu.MenuSeparator key="vc-e2ee-user-sep" />,
        <Menu.MenuItem
            id="vc-e2ee-user-action"
            label={peer ? "Post-Quantum E2EE Status anzeigen" : "Post-Quantum E2EE Handshake starten"}
            icon={LockIcon}
            action={async () => {
                if (dmChannel) {
                    if (!peer) {
                        await sendHandshake(dmChannel.id);
                        showE2eeToast(`🛡️ Hybrid-PQ Handshake an ${user.globalName || user.username} gesendet!`, "success");
                    } else {
                        openE2eeModal(dmChannel);
                    }
                } else {
                    openE2eeModal(undefined);
                    showE2eeToast("Öffne zuerst eine DM mit diesem Nutzer, um den Handshake zu senden.");
                }
            }}
        />
    );
};

export default definePlugin({
    name: "E2EEncryption",
    description: "Post-Quantum Ende-zu-Ende-Verschlüsselung (Hybrid ECDH P-384 + ML-KEM-768 • HKDF-SHA512 • AES-256-GCM) für 1:1 DMs und ausgewählte Discord-Channels.",
    authors: [{ name: "Custom Userplugin", id: 0n }],
    settings,

    contextMenus: {
        "channel-context": channelContextPatch,
        "user-context": userContextPatch
    },

    chatBarButton: {
        icon: LockIcon,
        render: E2eeChatBarButton
    },

    renderMessageAccessory: props =>
        !props.isMessageSnapshot
            ? <DecryptedAccessory message={props.message} />
            : null,

    flux: {
        MESSAGE_CREATE({ message }: { message: Message; }) {
            if (!message?.content) return;
            void processHandshakeMessage(message, true);
        }
    },

    commands: [
        {
            name: "e2ee-handshake",
            description: "Sendet einen Hybrid-PQ Handshake (ECDH P-384 + ML-KEM-768) in der aktuellen 1:1 DM.",
            inputType: ApplicationCommandInputType.BUILT_IN,
            execute: async (_args, ctx) => {
                if (!isDmChannel(ctx.channel)) {
                    sendBotMessage(ctx.channel.id, {
                        content: "⚠️ `/e2ee-handshake` funktioniert nur in 1:1 DMs. Für Server-Channels klicke auf das Schloss-Icon in der Chatleiste."
                    });
                    return;
                }
                await sendHandshake(ctx.channel.id);
            }
        },
        {
            name: "e2ee-toggle",
            description: "Aktiviert oder pausiert E2EE für die aktuelle DM bzw. den aktuellen Channel.",
            inputType: ApplicationCommandInputType.BUILT_IN,
            execute: async (_args, ctx) => {
                const channel = ctx.channel;
                if (isDmChannel(channel)) {
                    const peerId = getDmPeerId(channel);
                    if (!peerId || !getPeer(peerId)) {
                        sendBotMessage(channel.id, {
                            content: "⚠️ Für diese DM existiert noch keine Hybrid-PQ-Sitzung. Nutze `/e2ee-handshake` oder das Schloss-Icon."
                        });
                        return;
                    }
                    const next = !isDmEncryptionActive(peerId, settings.store.autoEncryptKnownPeers);
                    await setPeerEncryptionOverride(peerId, next);
                    sendBotMessage(channel.id, {
                        content: next ? "🛡️ Post-Quantum E2EE für diese DM aktiviert." : "🔓 E2EE für diese DM pausiert."
                    });
                    return;
                }

                if (!getChannelRecord(channel.id)) {
                    openE2eeModal(channel);
                    return;
                }
                const next = !isChannelEncryptionActive(channel.id);
                await setChannelEnabled(channel.id, next);
                sendBotMessage(channel.id, {
                    content: next ? "🛡️ Post-Quantum E2EE für diesen Channel aktiviert." : "🔓 E2EE für diesen Channel pausiert."
                });
            }
        },
        {
            name: "e2ee-config",
            description: "Öffnet die Post-Quantum E2EE-Einstellungen für den aktuellen Chat.",
            inputType: ApplicationCommandInputType.BUILT_IN,
            execute: (_args, ctx) => {
                openE2eeModal(ctx.channel);
            }
        }
    ],

    async start() {
        await initStorage();
        logger.info("E2EEncryption (Hybrid Post-Quantum v2) started.");
    },

    async onBeforeMessageSend(channelId, message) {
        if (!message.content) return;
        try {
            const encrypted = await encryptOutgoingText(channelId, message.content);
            if (!encrypted) return;

            if (encrypted.length > DISCORD_MAX_MESSAGE_LENGTH) {
                showE2eeToast(
                    "⚠️ Verschlüsselte Nachricht überschreitet Discords 2000-Zeichen-Limit! Bitte kürzen.",
                    "critical"
                );
                return { cancel: true };
            }

            message.content = encrypted;
        } catch (err) {
            logger.error("Failed to encrypt outgoing message", err);
            showE2eeToast("⚠️ Verschlüsselung fehlgeschlagen — Nachricht wurde NICHT gesendet.", "critical");
            return { cancel: true };
        }
    },

    async onBeforeMessageEdit(channelId, _messageId, message) {
        if (!message.content) return;
        try {
            const encrypted = await encryptOutgoingText(channelId, message.content);
            if (!encrypted) return;

            if (encrypted.length > DISCORD_MAX_MESSAGE_LENGTH) {
                showE2eeToast(
                    "⚠️ Verschlüsselte Bearbeitung überschreitet Discords 2000-Zeichen-Limit!",
                    "critical"
                );
                return { cancel: true };
            }

            message.content = encrypted;
        } catch (err) {
            logger.error("Failed to encrypt edited message", err);
            showE2eeToast("⚠️ Verschlüsselung der Bearbeitung fehlgeschlagen.", "critical");
            return { cancel: true };
        }
    }
});
