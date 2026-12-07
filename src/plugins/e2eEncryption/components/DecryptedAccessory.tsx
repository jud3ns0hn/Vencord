/*
 * Vencord Userplugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * Message accessory component that decrypts DM2, CH2, CHKEY2, HELLO, and ACK packets.
 */

import { Button } from "@components/Button";
import { sendMessage } from "@utils/discord";
import { Message } from "@vencord/discord-types";
import { ChannelStore, useEffect, UserStore, useState } from "@webpack/common";

import {
    ChannelKeyInvitePayload,
    computeIdentityFingerprint,
    decryptChannelKeyInvite,
    decryptChannelMessage,
    decryptDmMessage,
    parseWirePacket,
    WirePacket
} from "../crypto";
import {
    getDmPeerId,
    HandshakeProcessResult,
    isDmChannel,
    processHandshakeMessage,
    showE2eeToast
} from "../protocol";
import { settings } from "../settings";
import {
    getChannelRecord,
    getPeerCandidateRootKeys,
    resolveChannelKeyById,
    upsertChannelKey,
    upsertPeerSession,
    useE2eeState
} from "../storage";
import { openE2eeModal } from "./E2eeModal";
import { cl, KeyIcon, LockIcon } from "./Icons";

type DecryptResult =
    | { status: "loading"; }
    | { status: "decrypted"; plaintext: string; scope: "dm" | "channel"; keyId?: string; }
    | { status: "missing_key"; scope: "dm" | "channel"; reason: string; }
    | { status: "error"; reason: string; }
    | {
        status: "handshake";
        kind: "HELLO" | "ACK";
        fingerprint: string;
        isSelf: boolean;
        keyChanged: boolean;
        pendingSession?: HandshakeProcessResult["pendingSession"];
    }
    | { status: "chkey_invite"; invite: ChannelKeyInvitePayload; isSelf: boolean; };

export function DecryptedAccessory({ message }: { message: Message; }) {
    const packet = parseWirePacket(message.content);
    if (!packet) return null;

    return <DecryptedAccessoryInner message={message} packet={packet} />;
}

function DecryptedAccessoryInner({ message, packet }: { message: Message; packet: WirePacket; }) {
    const state = useE2eeState();
    const { showKeyFingerprintBadge } = settings.use(["showKeyFingerprintBadge"]);
    const [result, setResult] = useState<DecryptResult>({ status: "loading" });
    const [copied, setCopied] = useState(false);
    const [importedChannel, setImportedChannel] = useState(false);

    useEffect(() => {
        let cancelled = false;

        async function run() {
            const channel = ChannelStore.getChannel(message.channel_id);
            const myId = UserStore.getCurrentUser()?.id;
            const authorId = message.author?.id;

            if (!myId || !authorId) {
                if (!cancelled) setResult({ status: "error", reason: "Benutzerkontext nicht verfügbar." });
                return;
            }

            try {
                if (packet.type === "HELLO" || packet.type === "ACK") {
                    const isSelf = authorId === myId;
                    let fingerprint = "Hybrid PQ";
                    if (packet.type === "HELLO") {
                        fingerprint = await computeIdentityFingerprint(packet.p384PubB64, packet.mlkemPubB64);
                    }

                    let keyChanged = false;
                    let pendingSession: HandshakeProcessResult["pendingSession"];

                    if (!isSelf) {
                        const res = await processHandshakeMessage(message, false);
                        if (res.safetyNumber) fingerprint = res.safetyNumber;
                        if (res.status === "rejected_key_change") {
                            keyChanged = true;
                            pendingSession = res.pendingSession;
                        }
                    }

                    if (!cancelled) {
                        setResult({
                            status: "handshake",
                            kind: packet.type,
                            fingerprint,
                            isSelf,
                            keyChanged,
                            pendingSession
                        });
                    }
                    return;
                }

                if (packet.type === "DM2") {
                    if (!isDmChannel(channel)) {
                        if (!cancelled) {
                            setResult({ status: "error", reason: "DM-Verschlüsselungspaket außerhalb einer 1:1 DM." });
                        }
                        return;
                    }
                    const peerId = getDmPeerId(channel);
                    const candidateKeys = peerId ? getPeerCandidateRootKeys(peerId) : [];
                    if (candidateKeys.length === 0) {
                        if (!cancelled) {
                            setResult({
                                status: "missing_key",
                                scope: "dm",
                                reason: "Keine Hybrid-PQ-Sitzung für diesen Kontakt gespeichert. Starte einen Handshake über das Schloss-Icon."
                            });
                        }
                        return;
                    }

                    for (const rootKey of candidateKeys) {
                        try {
                            const plaintext = await decryptDmMessage(rootKey, packet.payload, message.channel_id, authorId);
                            if (!cancelled) {
                                setResult({ status: "decrypted", plaintext, scope: "dm" });
                            }
                            return;
                        } catch {
                            // Try next historical root key
                        }
                    }

                    if (!cancelled) {
                        setResult({
                            status: "error",
                            reason: "Entschlüsselung fehlgeschlagen (falscher Sitzungsschlüssel oder veränderte Nachricht)."
                        });
                    }
                    return;
                }

                if (packet.type === "CH2") {
                    const keyB64 = resolveChannelKeyById(message.channel_id, packet.keyId);
                    if (!keyB64) {
                        const existing = getChannelRecord(message.channel_id);
                        if (!cancelled) {
                            setResult({
                                status: "missing_key",
                                scope: "channel",
                                reason: existing
                                    ? `Anderer Channel-Schlüssel (Nachricht: ${packet.keyId}, lokal: ${existing.keyId}).`
                                    : "Kein E2EE-Schlüssel für diesen Channel konfiguriert."
                            });
                        }
                        return;
                    }

                    const plaintext = await decryptChannelMessage(keyB64, packet.payload, message.channel_id, authorId);
                    if (!cancelled) {
                        setResult({ status: "decrypted", plaintext, scope: "channel", keyId: packet.keyId });
                    }
                    return;
                }

                if (packet.type === "CHKEY2") {
                    if (!isDmChannel(channel)) {
                        if (!cancelled) setResult({ status: "error", reason: "Channel-Einladung nur in 1:1 DMs gültig." });
                        return;
                    }
                    const peerId = getDmPeerId(channel);
                    const candidateKeys = peerId ? getPeerCandidateRootKeys(peerId) : [];
                    if (candidateKeys.length === 0) {
                        if (!cancelled) {
                            setResult({
                                status: "missing_key",
                                scope: "dm",
                                reason: "Hybrid-PQ-Sitzung fehlt, um die Channel-Einladung zu entschlüsseln."
                            });
                        }
                        return;
                    }

                    for (const rootKey of candidateKeys) {
                        try {
                            const invite = await decryptChannelKeyInvite(rootKey, packet.payload, message.channel_id, authorId);
                            if (!cancelled) {
                                setResult({ status: "chkey_invite", invite, isSelf: authorId === myId });
                            }
                            return;
                        } catch {
                            // Try next historical root key
                        }
                    }

                    if (!cancelled) {
                        setResult({ status: "error", reason: "Channel-Einladung konnte nicht entschlüsselt werden." });
                    }
                }
            } catch {
                if (!cancelled) {
                    setResult({
                        status: "error",
                        reason: "Entschlüsselung fehlgeschlagen (falscher Schlüssel oder manipulierte Nachricht)."
                    });
                }
            }
        }

        void run();
        return () => { cancelled = true; };
    }, [message.id, message.content, state.identity?.p384PublicKeyB64, state.peers, state.channels]);

    const channel = ChannelStore.getChannel(message.channel_id);

    if (result.status === "loading") {
        return (
            <div className={cl("box", "loading")}>
                <LockIcon width={14} height={14} />
                <span>Entschlüssele (Hybrid PQ)…</span>
            </div>
        );
    }

    if (result.status === "handshake") {
        return (
            <div className={cl("box", result.keyChanged ? "warning" : "handshake")}>
                <div className={cl("header")}>
                    <KeyIcon width={14} height={14} />
                    <span>
                        {result.isSelf
                            ? `Hybrid-PQ Handshake gesendet (${result.kind} • ECDH P-384 + ML-KEM-768)`
                            : result.keyChanged
                                ? "⚠️ Kontakt hat eine neue Hybrid-PQ Identität gesendet!"
                                : `Hybrid-PQ Handshake (${result.kind} • ECDH P-384 + ML-KEM-768)`}
                    </span>
                    <code className={cl("fingerprint")}>{result.fingerprint}</code>
                </div>
                {result.keyChanged && !result.isSelf && result.pendingSession && (
                    <div className={cl("actions")}>
                        <Button
                            size="xs"
                            variant="primary"
                            onClick={async () => {
                                const p = result.pendingSession!;
                                await upsertPeerSession({
                                    userId: p.userId,
                                    username: p.username,
                                    peerP384PubB64: p.peerP384PubB64,
                                    dmRootKeyB64: p.dmRootKeyB64,
                                    safetyNumber: p.safetyNumber,
                                    allowKeyChange: true
                                });
                                if (p.ackPacket) {
                                    await sendMessage(message.channel_id, { content: p.ackPacket });
                                }
                                showE2eeToast("Neue Hybrid-PQ Identität übernommen!", "success");
                            }}
                        >
                            Neue Identität akzeptieren
                        </Button>
                    </div>
                )}
            </div>
        );
    }

    if (result.status === "chkey_invite") {
        const targetChan = ChannelStore.getChannel(result.invite.channelId);
        const chanLabel = targetChan?.name ? `#${targetChan.name}` : (result.invite.channelName ? `#${result.invite.channelName}` : result.invite.channelId);

        return (
            <div className={cl("box", "handshake")}>
                <div className={cl("header")}>
                    <KeyIcon width={14} height={14} />
                    <span>
                        {result.isSelf
                            ? `Post-Quantum Channel-Schlüssel für ${chanLabel} geteilt`
                            : `Post-Quantum Channel-Schlüssel für ${chanLabel} erhalten`}
                    </span>
                </div>
                {!result.isSelf && (
                    <div className={cl("actions")}>
                        <Button
                            size="xs"
                            variant={importedChannel ? "positive" : "primary"}
                            disabled={importedChannel}
                            onClick={async () => {
                                await upsertChannelKey(result.invite.channelId, result.invite.keyB64, {
                                    channelName: targetChan?.name || result.invite.channelName,
                                    enabled: true
                                });
                                setImportedChannel(true);
                                showE2eeToast(`🛡️ Channel-Schlüssel für ${chanLabel} übernommen!`, "success");
                            }}
                        >
                            {importedChannel ? "Übernommen ✓" : "Channel-Schlüssel übernehmen"}
                        </Button>
                    </div>
                )}
            </div>
        );
    }

    if (result.status === "missing_key" || result.status === "error") {
        return (
            <div className={cl("box", "error")}>
                <div className={cl("header")}>
                    <LockIcon width={14} height={14} />
                    <span>{result.reason}</span>
                </div>
                {channel && (
                    <div className={cl("actions")}>
                        <Button size="xs" variant="secondary" onClick={() => openE2eeModal(channel)}>
                            E2EE konfigurieren
                        </Button>
                    </div>
                )}
            </div>
        );
    }

    return (
        <div className={cl("box", "decrypted")}>
            {showKeyFingerprintBadge && (
                <div className={cl("header")}>
                    <LockIcon width={13} height={13} />
                    <span>
                        {result.scope === "dm"
                            ? "Post-Quantum E2EE (ECDH P-384 + ML-KEM-768 • AES-256-GCM)"
                            : `Post-Quantum E2EE (Channel • ${result.keyId})`}
                    </span>
                    <button
                        type="button"
                        className={cl("copy-btn")}
                        onClick={() => {
                            navigator.clipboard?.writeText(result.plaintext);
                            setCopied(true);
                            setTimeout(() => setCopied(false), 1500);
                        }}
                    >
                        {copied ? "Kopiert ✓" : "Kopieren"}
                    </button>
                </div>
            )}
            <div className={cl("plaintext")}>{result.plaintext}</div>
        </div>
    );
}
