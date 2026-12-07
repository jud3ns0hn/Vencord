/*
 * Vencord Plugin: E2EEncryption
 * Plugin settings definition.
 */

import { definePluginSettings } from "@api/Settings";
import { OptionType } from "@utils/types";

export const settings = definePluginSettings({
    autoEncryptKnownPeers: {
        type: OptionType.BOOLEAN,
        description: "Automatically encrypt DMs with peers who have a completed E2EE session",
        default: true
    },
    encryptAttachments: {
        type: OptionType.BOOLEAN,
        description: "Automatically encrypt uploaded images, GIFs, videos & files (.e2ee.bin) when E2EE is active",
        default: true
    },
    autoRespondHandshake: {
        type: OptionType.BOOLEAN,
        description: "Automatically respond to incoming E2EE handshakes ([E2EE2:H:...])",
        default: true
    },
    autoAcceptKeyUpdates: {
        type: OptionType.BOOLEAN,
        description: "Automatically accept new identity keys from known peers (disable for strict MITM protection)",
        default: false
    },
    showKeyFingerprintBadge: {
        type: OptionType.BOOLEAN,
        description: "Show encryption header badge on decrypted messages",
        default: true
    },
    showUnencryptedBadge: {
        type: OptionType.BOOLEAN,
        description: "Show an unlocked icon badge next to unencrypted messages",
        default: true
    },
    onlyShowDecrypted: {
        type: OptionType.BOOLEAN,
        description: "Only show decrypted content (hides raw [E2EE2:...] ciphertext & .e2ee.bin files so encrypted chats look like normal Discord messages)",
        default: true
    },
    showStatusToasts: {
        type: OptionType.BOOLEAN,
        description: "Show toast notifications for handshakes and status changes",
        default: true
    }
});
