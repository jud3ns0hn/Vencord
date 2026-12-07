/*
 * Vencord Plugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * Message header decoration badge showing encryption/decryption status next to every E2EE message & file.
 */

import { MessageDecorationProps } from "@api/MessageDecorations";
import { Tooltip } from "@webpack/common";

import { isEncryptedAttachmentName, parseWirePacket } from "../crypto";
import { getDmPeerId, isDmChannel } from "../protocol";
import { getChannelRecord, getPeer, resolveChannelKeyById, useE2eeState } from "../storage";
import { openE2eeModal } from "./E2eeModal";
import { cl, KeyIcon, LockIcon } from "./Icons";

export function E2eeMessageBadge({ message, channel }: MessageDecorationProps) {
    useE2eeState();

    const packet = parseWirePacket(message.content);
    const hasEncryptedFiles = Boolean(
        message.attachments?.some(att => isEncryptedAttachmentName(att.filename))
    );

    if (!packet && !hasEncryptedFiles) return null;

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
