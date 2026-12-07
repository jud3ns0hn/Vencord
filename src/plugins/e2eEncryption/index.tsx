/*
 * Vencord Plugin: E2EEncryption (v2 — Hybrid Post-Quantum)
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
import { ChannelStore, DraftType, Menu, UploadAttachmentStore, UserStore } from "@webpack/common";

import { clearDecryptedAttachmentCache, encryptAndSendFiles } from "./attachments";
import { E2eeChatBarButton } from "./components/ChatBarLockButton";
import { DecryptedAccessory } from "./components/DecryptedAccessory";
import { openE2eeModal } from "./components/E2eeModal";
import { LockIcon } from "./components/Icons";
import { E2eeMessageBadge } from "./components/MessageBadge";
import {
    encryptChannelMessage,
    encryptDmMessage,
    isE2eeWireMessage,
    isEncryptedAttachmentName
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
            label={active ? "Post-Quantum E2EE (Active)" : "Configure Post-Quantum E2EE"}
            icon={LockIcon}
            action={() => openE2eeModal(channel)}
        />,
        hasChannelKey ? (
            <Menu.MenuItem
                id="vc-e2ee-channel-toggle"
                label={active ? "Pause Channel E2EE" : "Enable Channel E2EE"}
                action={async () => {
                    await setChannelEnabled(channel.id, !active);
                    showE2eeToast(
                        !active
                            ? `🛡️ E2EE enabled for #${channel.name || "channel"}`
                            : `🔓 E2EE paused for #${channel.name || "channel"}`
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
            label={peer ? "View Post-Quantum E2EE Status" : "Start Post-Quantum E2EE Handshake"}
            icon={LockIcon}
            action={async () => {
                if (dmChannel) {
                    if (!peer) {
                        await sendHandshake(dmChannel.id);
                        showE2eeToast(`🛡️ Hybrid PQ handshake sent to ${user.globalName || user.username}!`, "success");
                    } else {
                        openE2eeModal(dmChannel);
                    }
                } else {
                    openE2eeModal(undefined);
                    showE2eeToast("Open a DM with this user first to send a handshake.");
                }
            }}
        />
    );
};

export default definePlugin({
    name: "E2EEncryption",
    description: "Post-Quantum End-to-End Encryption (Hybrid ECDH P-384 + ML-KEM-768 • HKDF-SHA512 • AES-256-GCM) for 1:1 DMs and selected Discord channels.",
    authors: [{ name: "Custom Plugin", id: 0n }],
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

    renderMessageDecoration: props => <E2eeMessageBadge {...props} />,

    flux: {
        MESSAGE_CREATE({ message }: { message: Message; }) {
            if (!message?.content) return;
            void processHandshakeMessage(message, true);
        }
    },

    commands: [
        {
            name: "e2ee-handshake",
            description: "Send a Hybrid PQ handshake (ECDH P-384 + ML-KEM-768) in the current 1:1 DM.",
            inputType: ApplicationCommandInputType.BUILT_IN,
            execute: async (_args, ctx) => {
                if (!isDmChannel(ctx.channel)) {
                    sendBotMessage(ctx.channel.id, {
                        content: "⚠️ `/e2ee-handshake` only works in 1:1 DMs. For server channels, click the lock icon or run `/e2ee-config`."
                    });
                    return;
                }
                await sendHandshake(ctx.channel.id);
            }
        },
        {
            name: "e2ee-toggle",
            description: "Enable or pause E2EE for the current DM or channel.",
            inputType: ApplicationCommandInputType.BUILT_IN,
            execute: async (_args, ctx) => {
                const channel = ctx.channel;
                if (isDmChannel(channel)) {
                    const peerId = getDmPeerId(channel);
                    if (!peerId || !getPeer(peerId)) {
                        sendBotMessage(channel.id, {
                            content: "⚠️ No Hybrid PQ session exists for this DM yet. Use `/e2ee-handshake` or the lock icon."
                        });
                        return;
                    }
                    const next = !isDmEncryptionActive(peerId, settings.store.autoEncryptKnownPeers);
                    await setPeerEncryptionOverride(peerId, next);
                    sendBotMessage(channel.id, {
                        content: next ? "🛡️ Post-Quantum E2EE enabled for this DM." : "🔓 E2EE paused for this DM."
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
                    content: next ? "🛡️ Post-Quantum E2EE enabled for this channel." : "🔓 E2EE paused for this channel."
                });
            }
        },
        {
            name: "e2ee-config",
            description: "Open Post-Quantum E2EE settings for the current chat.",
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

    stop() {
        clearDecryptedAttachmentCache();
    },

    async onBeforeMessageSend(channelId, message, options) {
        const channel = ChannelStore.getChannel(channelId);
        const active = isEncryptionActiveForChannel(channel);

        // Automatically intercept & encrypt pending attachments (images, GIFs, videos, files)
        if (active && settings.store.encryptAttachments) {
            const pendingUploads = UploadAttachmentStore.getUploads(channelId, DraftType.ChannelMessage) ?? [];
            const unencryptedFiles = pendingUploads
                .map(u => u?.item?.file)
                .filter((f): f is File => Boolean(f) && !isEncryptedAttachmentName(f.name));

            if (unencryptedFiles.length > 0) {
                showE2eeToast(`🔒 Encrypting & uploading ${unencryptedFiles.length} file(s)…`);
                void encryptAndSendFiles({
                    channelId,
                    files: unencryptedFiles,
                    plaintextMessage: message.content,
                    messageReference: options?.messageReference,
                    clearDraft: true
                }).then(() => {
                    showE2eeToast("🛡️ Encrypted file(s) sent!", "success");
                }).catch(err => {
                    logger.error("Failed to encrypt/upload attachments", err);
                    showE2eeToast(`⚠️ Encrypted upload failed: ${String(err)}`, "critical");
                });
                return { cancel: true };
            }
        }

        if (!message.content) return;
        try {
            const encrypted = await encryptOutgoingText(channelId, message.content);
            if (!encrypted) return;

            if (encrypted.length > DISCORD_MAX_MESSAGE_LENGTH) {
                showE2eeToast(
                    "⚠️ Encrypted message exceeds Discord's 2000-character limit! Please shorten it.",
                    "critical"
                );
                return { cancel: true };
            }

            message.content = encrypted;
        } catch (err) {
            logger.error("Failed to encrypt outgoing message", err);
            showE2eeToast("⚠️ Encryption failed — message was NOT sent.", "critical");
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
                    "⚠️ Encrypted edit exceeds Discord's 2000-character limit!",
                    "critical"
                );
                return { cancel: true };
            }

            message.content = encrypted;
        } catch (err) {
            logger.error("Failed to encrypt edited message", err);
            showE2eeToast("⚠️ Failed to encrypt edited message.", "critical");
            return { cancel: true };
        }
    }
});
