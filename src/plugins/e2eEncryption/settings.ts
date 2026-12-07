/*
 * Vencord Userplugin: E2EEncryption
 * Plugin settings definition.
 */

import { definePluginSettings } from "@api/Settings";
import { OptionType } from "@utils/types";

export const settings = definePluginSettings({
    autoEncryptKnownPeers: {
        type: OptionType.BOOLEAN,
        description: "DMs mit Personen, die das Plugin haben (bekannter Public Key), automatisch verschlüsseln",
        default: true
    },
    autoRespondHandshake: {
        type: OptionType.BOOLEAN,
        description: "Auf eingehende E2EE-Handshakes ([E2EE:HELLO:...]) automatisch mit eigenem Public Key antworten",
        default: true
    },
    autoAcceptKeyUpdates: {
        type: OptionType.BOOLEAN,
        description: "Neue Public Keys von bereits bekannten Kontakten automatisch übernehmen (deaktivieren für strengeren MITM-Schutz)",
        default: false
    },
    showKeyFingerprintBadge: {
        type: OptionType.BOOLEAN,
        description: "Sicherheits-Badge (🔒 E2EE) bei entschlüsselten Nachrichten anzeigen",
        default: true
    },
    showStatusToasts: {
        type: OptionType.BOOLEAN,
        description: "Toast-Benachrichtigungen bei Handshakes und Statusänderungen anzeigen",
        default: true
    }
});
