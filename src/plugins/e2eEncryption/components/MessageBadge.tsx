/*
 * Vencord Plugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * Message header decoration badge showing encryption/decryption/unencrypted status next to every message & file.
 */

import { MessageDecorationProps } from "@api/MessageDecorations";
import { Tooltip } from "@webpack/common";

import { isEncryptedAttachmentName, parseWirePacket } from "../crypto";
import { getDmPeerId, isDmChannel } from "../protocol";
import { settings } from "../settings";
import { getChannelRecord, getPeer, resolveChannelKeyById, useE2eeState } from "../storage";
import { openE2eeModal } from "./E2eeModal";
import { cl, KeyIcon, LockIcon, UnlockIcon } from "./Icons";

export function E2eeMessageBadge({ message, channel }: MessageDecorationProps) {
    useE2eeState();
    const { showUnencryptedBadge } = settings.use(["showUnencryptedBadge"]);

    const packet = parseWirePacket(message.content);
    const hasEncryptedFiles = Boolean(
        message.attachments?.some(att => isEncryptedAttachmentName(att.filename))
    );

    // Unencrypted normal message / reply
    if (!packet && !hasEncryptedFiles) {
        if (!showUnencryptedBadge) return null;
        // Skip system/join/call notices (keep normal messages=0 and replies=19)
        if (message.type !== 0 && message.type !== 19) return null;
        if (message.author?.bot && !message.content && !message.attachments?.length) return null;

        const dm = isDmChannel(channel);
        const peerId = dm ? getDmPeerId(channel) : null;
        const hasKey = dm
            ? Boolean(peerId && getPeer(peerId))
            : Boolean(getChannelRecord(message.channel_id));

        const tooltip = hasKey
            ? "Unencrypted message — E2EE was off when this was sent (click to open E2EE settings)"
            : dm
                ? "Unencrypted message — no E2EE key exchanged yet (click to send handshake)"
                : "Unencrypted message — channel E2EE not configured (click to configure)";

        return (
            <Tooltip text={tooltip}>
                {tooltipProps => (
                    <span
                        {...tooltipProps}
                        role="button"
                        tabIndex={0}
                        className={cl("msg-badge", "msg-badge-unencrypted")}
                        onClick={e => {
                            e.stopPropagation();
                            openE2eeModal(channel);
                        }}
                        onKeyDown={e => {
                            if (e.key === "Enter" || e.key === " ") {
                                e.preventDefault();
                                openE2eeModal(channel);
                            }
                        }}
                    >
                        <UnlockIcon width={11} height={11} />
                        <span>Unencrypted</span>
                    </span>
                )}
            </Tooltip>
        );
    }

    let variant: "decrypted" | "locked" | "handshake" = "decrypted";
    let label = "E2EE";
    let tooltip = "Post-Quantum End-to-End Encrypted & Decrypted";

    if (packet && (packet.type === "HELLO" || packet.type === "ACK" || packet.type === "CHKEY2")) {
        variant = "handshake";
        label = packet.type === "CHKEY2" ? "PQ Key" : "PQ Handshake";
        tooltip = packet.type === "CHKEY2"
            ? "Post-Quantum Encrypted Channel Key Invite"
            : "Hybrid Post-Quantum Key Exchange (ECDH P-384 + ML-KEM-768)";
    } else {
        const dm = isDmChannel(channel);
        let hasKey = false;

        if (packet?.type === "DM2") {
            const peerId = getDmPeerId(channel);
            hasKey = Boolean(peerId && getPeer(peerId));
        } else if (packet?.type === "CH2") {
            hasKey = Boolean(resolveChannelKeyById(message.channel_id, packet.keyId));
        } else if (hasEncryptedFiles) {
            if (dm) {
                const peerId = getDmPeerId(channel);
                hasKey = Boolean(peerId && getPeer(peerId));
            } else {
                hasKey = Boolean(getChannelRecord(message.channel_id));
            }
        }

        if (!hasKey) {
            variant = "locked";
            label = "Locked";
            tooltip = "Encrypted with Post-Quantum E2EE — missing key (click to configure)";
        } else if (hasEncryptedFiles && !packet) {
            variant = "decrypted";
            label = "E2EE File";
            tooltip = "Post-Quantum Encrypted File / Media (decrypted locally)";
        } else if (hasEncryptedFiles && packet) {
            variant = "decrypted";
            label = "E2EE + File";
            tooltip = "Post-Quantum Encrypted Message & File (decrypted locally)";
        } else {
            variant = "decrypted";
            label = "E2EE";
            tooltip = dm
                ? "Post-Quantum End-to-End Encrypted DM (ECDH P-384 + ML-KEM-768 • AES-256-GCM)"
                : "Post-Quantum End-to-End Encrypted Channel Message (AES-256-GCM)";
        }
    }

    return (
        <Tooltip text={tooltip}>
            {tooltipProps => (
                <span
                    {...tooltipProps}
                    role="button"
                    tabIndex={0}
                    className={cl("msg-badge", `msg-badge-${variant}`)}
                    onClick={e => {
                        e.stopPropagation();
                        openE2eeModal(channel);
                    }}
                    onKeyDown={e => {
                        if (e.key === "Enter" || e.key === " ") {
                            e.preventDefault();
                            openE2eeModal(channel);
                        }
                    }}
                >
                    {variant === "handshake"
                        ? <KeyIcon width={11} height={11} />
                        : <LockIcon width={11} height={11} />}
                    <span>{label}</span>
                </span>
            )}
        </Tooltip>
    );
}
