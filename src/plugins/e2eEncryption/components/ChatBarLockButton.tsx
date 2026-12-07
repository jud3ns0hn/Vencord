/*
 * Vencord Userplugin: E2EEncryption
 * Chat bar lock button showing live E2EE state for the current DM or channel.
 */

import { ChatBarButton, ChatBarButtonFactory } from "@api/ChatButtons";

import { getDmPeerId, isDmChannel, showE2eeToast } from "../protocol";
import { settings } from "../settings";
import {
    getChannelRecord,
    getPeer,
    isChannelEncryptionActive,
    isDmEncryptionActive,
    setChannelEnabled,
    setPeerEncryptionOverride,
    useE2eeState
} from "../storage";
import { openE2eeModal } from "./E2eeModal";
import { cl, LockIcon, UnlockIcon } from "./Icons";

export const E2eeChatBarButton: ChatBarButtonFactory = ({ isMainChat, channel }) => {
    useE2eeState();
    const { autoEncryptKnownPeers } = settings.use(["autoEncryptKnownPeers"]);

    if (!isMainChat || !channel) return null;

    const dm = isDmChannel(channel);
    const peerId = dm ? getDmPeerId(channel) : null;
    const peer = peerId ? getPeer(peerId) : undefined;
    const chanRecord = !dm ? getChannelRecord(channel.id) : undefined;

    const hasKey = dm ? Boolean(peer) : Boolean(chanRecord);
    const isActive = dm
        ? Boolean(peerId && isDmEncryptionActive(peerId, autoEncryptKnownPeers))
        : isChannelEncryptionActive(channel.id);

    const tooltip = isActive
        ? "E2EE aktiv (Klick: Einstellungen • Shift+Klick / Rechtsklick: Pausieren)"
        : hasKey
            ? "E2EE pausiert (Klick: Einstellungen • Shift+Klick / Rechtsklick: Aktivieren)"
            : "E2EE einrichten (Klick zum Öffnen)";

    const quickToggle = async () => {
        if (!hasKey) {
            openE2eeModal(channel);
            return;
        }
        if (dm && peerId) {
            const next = !isActive;
            await setPeerEncryptionOverride(peerId, next);
            showE2eeToast(
                next ? "🔒 E2EE für diese DM aktiviert" : "🔓 E2EE für diese DM pausiert"
            );
        } else {
            const next = !isActive;
            await setChannelEnabled(channel.id, next);
            showE2eeToast(
                next ? `🔒 E2EE für #${channel.name || "Channel"} aktiviert` : `🔓 E2EE für #${channel.name || "Channel"} pausiert`
            );
        }
    };

    const stateClass = isActive
        ? cl("btn-active")
        : hasKey
            ? cl("btn-paused")
            : cl("btn-inactive");

    return (
        <ChatBarButton
            tooltip={tooltip}
            onClick={e => {
                if (e.shiftKey) {
                    void quickToggle();
                } else {
                    openE2eeModal(channel);
                }
            }}
            onContextMenu={e => {
                e.preventDefault();
                void quickToggle();
            }}
            buttonProps={{
                "aria-haspopup": "dialog",
                "aria-label": "E2EE Verschlüsselung"
            }}
        >
            {isActive
                ? <LockIcon className={stateClass} />
                : <UnlockIcon className={stateClass} />}
        </ChatBarButton>
    );
};
