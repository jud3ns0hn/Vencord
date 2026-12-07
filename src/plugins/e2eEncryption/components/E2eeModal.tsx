/*
 * Vencord Userplugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * Interactive modal for Hybrid PQ DM handshake, channel encryption/rotation, peer/channel management, and backup.
 */

import { Button } from "@components/Button";
import { Divider } from "@components/Divider";
import { FormSwitch } from "@components/FormSwitch";
import { Heading } from "@components/Heading";
import { Margins } from "@components/margins";
import { Paragraph } from "@components/Paragraph";
import { Channel, RenderModalProps } from "@vencord/discord-types";
import { ChannelStore, Modal, openModal, TextInput, useEffect, UserStore, useState } from "@webpack/common";

import {
    computeIdentityFingerprint,
    deriveChannelKeyFromPassphrase,
    formatChannelInviteToken,
    generateRandomChannelKeyB64,
    parseChannelInviteToken,
    PROTOCOL_SUITE_LABEL
} from "../crypto";
import { getDmPeerId, isDmChannel, sendHandshake, shareChannelKeyWithPeerInDm, showE2eeToast } from "../protocol";
import { settings } from "../settings";
import {
    exportBackupJson,
    getChannelRecord,
    getPeer,
    importBackupJson,
    isChannelEncryptionActive,
    isDmEncryptionActive,
    regenerateIdentity,
    removeChannelKey,
    removePeer,
    setChannelEnabled,
    setPeerEncryptionOverride,
    upsertChannelKey,
    useE2eeState
} from "../storage";
import { cl } from "./Icons";

type TabId = "current" | "manage" | "identity";

function E2eeModalContent({ rootProps, channel }: { rootProps: RenderModalProps; channel?: Channel | null; }) {
    const state = useE2eeState();
    const { autoEncryptKnownPeers } = settings.use(["autoEncryptKnownPeers"]);
    const [tab, setTab] = useState<TabId>(channel ? "current" : "manage");

    const [myFingerprint, setMyFingerprint] = useState<string>("…");
    const [passphrase, setPassphrase] = useState("");
    const [inviteTokenInput, setInviteTokenInput] = useState("");
    const [busy, setBusy] = useState(false);
    const [backupInput, setBackupInput] = useState("");

    const dm = isDmChannel(channel);
    const peerId = dm ? getDmPeerId(channel) : null;
    const peer = peerId ? getPeer(peerId) : undefined;
    const peerUser = peerId ? UserStore.getUser(peerId) : undefined;
    const channelRecord = channel && !dm ? getChannelRecord(channel.id) : undefined;

    useEffect(() => {
        if (!state.identity?.p384PublicKeyB64 || !state.identity?.mlkemPublicKeyB64) return;
        void computeIdentityFingerprint(
            state.identity.p384PublicKeyB64,
            state.identity.mlkemPublicKeyB64
        ).then(setMyFingerprint);
    }, [state.identity?.p384PublicKeyB64, state.identity?.mlkemPublicKeyB64]);

    const dmActive = Boolean(peerId && isDmEncryptionActive(peerId, autoEncryptKnownPeers));
    const channelActive = Boolean(channel && !dm && isChannelEncryptionActive(channel.id));
    const allChannels = Object.values(state.channels);
    const allPeers = Object.values(state.peers);

    const handleSendHandshake = async () => {
        if (!channel) return;
        setBusy(true);
        try {
            await sendHandshake(channel.id);
            showE2eeToast("🛡️ Hybrid-PQ Handshake (ECDH P-384 + ML-KEM-768) gesendet!", "success");
        } catch (err) {
            showE2eeToast(`Fehler beim Senden: ${String(err)}`, "critical");
        } finally {
            setBusy(false);
        }
    };

    const handleDerivePassphrase = async () => {
        if (!channel || !passphrase.trim()) return;
        setBusy(true);
        try {
            const keyB64 = await deriveChannelKeyFromPassphrase(passphrase.trim(), channel.id);
            const rec = await upsertChannelKey(channel.id, keyB64, {
                channelName: channel.name,
                enabled: true
            });
            setPassphrase("");
            showE2eeToast(`🛡️ Channel-Schlüssel gesetzt (PBKDF2-SHA512 • Key-ID: ${rec.keyId})`, "success");
        } catch (err) {
            showE2eeToast(`Fehler: ${String(err)}`, "critical");
        } finally {
            setBusy(false);
        }
    };

    const handleGenerateRandomChannelKey = async (isRotation = false) => {
        if (!channel) return;
        setBusy(true);
        try {
            const keyB64 = generateRandomChannelKeyB64();
            const rec = await upsertChannelKey(channel.id, keyB64, {
                channelName: channel.name,
                enabled: true
            });
            const token = formatChannelInviteToken(channel.id, keyB64);
            await navigator.clipboard?.writeText(token);
            showE2eeToast(
                isRotation
                    ? `🔄 Channel-Schlüssel rotiert (${rec.keyId}) & neues Token kopiert! Alte Nachrichten bleiben lesbar.`
                    : `🛡️ 256-Bit Channel-Schlüssel erstellt (${rec.keyId}) & Token kopiert!`,
                "success"
            );
        } catch (err) {
            showE2eeToast(`Fehler: ${String(err)}`, "critical");
        } finally {
            setBusy(false);
        }
    };

    const handleImportInviteToken = async () => {
        const parsed = parseChannelInviteToken(inviteTokenInput);
        if (!parsed) {
            showE2eeToast("Ungültiges Token-Format (erwartet: e2ee2-chan:<channelId>:<key>)", "critical");
            return;
        }
        const targetChan = ChannelStore.getChannel(parsed.channelId);
        const rec = await upsertChannelKey(parsed.channelId, parsed.keyB64, {
            channelName: targetChan?.name,
            enabled: true
        });
        setInviteTokenInput("");
        showE2eeToast(`🛡️ Schlüssel für #${targetChan?.name || parsed.channelId} importiert (${rec.keyId})`, "success");
    };

    return (
        <Modal
            {...rootProps}
            title="🛡️ Post-Quantum Ende-zu-Ende-Verschlüsselung (E2EE v2)"
            size="md"
        >
            <div className={cl("card", Margins.bottom16)}>
                <div className={cl("card-label")}>Aktive Krypto-Suite</div>
                <div className={cl("muted")}>{PROTOCOL_SUITE_LABEL}</div>
                <div className={cl("muted")}>Per-Message HKDF-SHA512 • 32-Byte Längen-Padding • AAD-Bindung</div>
            </div>

            <div className={cl("tabs")}>
                {channel && (
                    <Button
                        size="small"
                        variant={tab === "current" ? "primary" : "secondary"}
                        onClick={() => setTab("current")}
                    >
                        Aktueller Chat
                    </Button>
                )}
                <Button
                    size="small"
                    variant={tab === "manage" ? "primary" : "secondary"}
                    onClick={() => setTab("manage")}
                >
                    Kontakte & Channels ({allPeers.length + allChannels.length})
                </Button>
                <Button
                    size="small"
                    variant={tab === "identity" ? "primary" : "secondary"}
                    onClick={() => setTab("identity")}
                >
                    Identität & Backup
                </Button>
            </div>

            <Divider className={Margins.bottom16} />

            {tab === "current" && channel && dm && (
                <div>
                    <Heading className={Margins.bottom8}>
                        1:1 DM mit {peerUser?.globalName || peerUser?.username || peer?.username || peerId}
                    </Heading>

                    {peer ? (
                        <>
                            <Paragraph className={Margins.bottom16}>
                                Status: <strong>{dmActive ? "🛡️ Aktiv (Hybrid PQ: ECDH P-384 + ML-KEM-768)" : "🔓 Pausiert"}</strong>
                            </Paragraph>

                            <FormSwitch
                                title="Nachrichten in dieser DM verschlüsseln"
                                description="Jede Nachricht erhält einen eigenen HKDF-SHA512-Schlüssel + 32-Byte Padding."
                                value={dmActive}
                                onChange={v => {
                                    if (peerId) void setPeerEncryptionOverride(peerId, v);
                                }}
                                hideBorder
                            />

                            <div className={cl("card", Margins.top8, Margins.bottom16)}>
                                <div className={cl("card-label")}>Gemeinsame Sicherheitsnummer (zum Abgleichen gegen MITM)</div>
                                <code className={cl("code-block")}>{peer.safetyNumber}</code>
                            </div>

                            <div className={cl("row", Margins.bottom16)}>
                                <Button size="small" variant="secondary" disabled={busy} onClick={handleSendHandshake}>
                                    🔄 Schlüssel rotieren (neuer PQ-Handshake)
                                </Button>
                                <Button
                                    size="small"
                                    variant="dangerSecondary"
                                    onClick={async () => {
                                        if (peerId) {
                                            await removePeer(peerId);
                                            showE2eeToast("Sitzung & Schlüssel entfernt.");
                                        }
                                    }}
                                >
                                    Entfernen
                                </Button>
                            </div>

                            {allChannels.length > 0 && (
                                <>
                                    <Divider className={Margins.bottom16} />
                                    <Heading className={Margins.bottom8}>
                                        Channel-Schlüssel Post-Quantum-sicher teilen
                                    </Heading>
                                    <Paragraph className={Margins.bottom8}>
                                        Sendet den ausgewählten Channel-Schlüssel verschlüsselt über eure Hybrid-PQ 1:1 DM.
                                    </Paragraph>
                                    <div className={cl("list")}>
                                        {allChannels.map(ch => {
                                            const cObj = ChannelStore.getChannel(ch.channelId);
                                            const label = cObj?.name ? `#${cObj.name}` : (ch.channelName ? `#${ch.channelName}` : ch.channelId);
                                            return (
                                                <div key={ch.channelId} className={cl("list-item")}>
                                                    <div>
                                                        <strong>{label}</strong>
                                                        <div className={cl("muted")}>Key-ID: {ch.keyId}</div>
                                                    </div>
                                                    <Button
                                                        size="xs"
                                                        variant="primary"
                                                        disabled={busy}
                                                        onClick={async () => {
                                                            setBusy(true);
                                                            try {
                                                                await shareChannelKeyWithPeerInDm(channel.id, ch.channelId);
                                                                showE2eeToast(`Channel-Schlüssel für ${label} PQ-sicher geteilt!`, "success");
                                                            } catch (err) {
                                                                showE2eeToast(String(err), "critical");
                                                            } finally {
                                                                setBusy(false);
                                                            }
                                                        }}
                                                    >
                                                        Senden
                                                    </Button>
                                                </div>
                                            );
                                        })}
                                    </div>
                                </>
                            )}
                        </>
                    ) : (
                        <div>
                            <Paragraph className={Margins.bottom16}>
                                Für diesen Kontakt existiert noch keine Hybrid-PQ-Sitzung. Sende einen Handshake (ECDH P-384 + ML-KEM-768) — hat die andere Person das Plugin aktiviert, antwortet ihr Client automatisch!
                            </Paragraph>
                            <Button variant="primary" disabled={busy} onClick={handleSendHandshake}>
                                🛡️ Post-Quantum Handshake senden
                            </Button>
                        </div>
                    )}
                </div>
            )}

            {tab === "current" && channel && !dm && (
                <div>
                    <Heading className={Margins.bottom8}>
                        Channel: #{channel.name || channel.id}
                    </Heading>

                    {channelRecord ? (
                        <>
                            <FormSwitch
                                title="Verschlüsselung in diesem Channel aktiv"
                                description={`256-Bit PQ-sicher • Aktive Key-ID: ${channelRecord.keyId}`}
                                value={channelActive}
                                onChange={v => void setChannelEnabled(channel.id, v)}
                                hideBorder
                            />

                            <div className={cl("row", Margins.top8, Margins.bottom16)}>
                                <Button
                                    size="small"
                                    variant="primary"
                                    onClick={() => {
                                        const token = formatChannelInviteToken(channel.id, channelRecord.keyB64);
                                        navigator.clipboard?.writeText(token);
                                        showE2eeToast("Channel-Einladungs-Token kopiert!", "success");
                                    }}
                                >
                                    Einladungs-Token kopieren
                                </Button>
                                <Button
                                    size="small"
                                    variant="secondary"
                                    disabled={busy}
                                    onClick={() => void handleGenerateRandomChannelKey(true)}
                                >
                                    🔄 Schlüssel rotieren
                                </Button>
                                <Button
                                    size="small"
                                    variant="dangerSecondary"
                                    onClick={async () => {
                                        await removeChannelKey(channel.id);
                                        showE2eeToast("Channel-Schlüssel gelöscht.");
                                    }}
                                >
                                    Löschen
                                </Button>
                            </div>
                            <Divider className={Margins.bottom16} />
                        </>
                    ) : (
                        <Paragraph className={Margins.bottom16}>
                            Dieser Channel ist noch nicht verschlüsselt. Lege eine starke Passphrase fest oder generiere einen zufälligen 256-Bit-Schlüssel (128-Bit Quantensicherheit).
                        </Paragraph>
                    )}

                    <Heading className={Margins.bottom8}>Option A: Gemeinsame Passphrase (PBKDF2-SHA512 • 600k)</Heading>
                    <Paragraph className={Margins.bottom8}>
                        Alle Personen im Channel mit derselben Passphrase leiten lokal denselben 256-Bit-Schlüssel ab.
                    </Paragraph>
                    <div className={cl("row", Margins.bottom16)}>
                        <div className={cl("grow")}>
                            <TextInput
                                type="password"
                                value={passphrase}
                                onChange={setPassphrase}
                                placeholder="Starke geheime Passphrase eingeben…"
                            />
                        </div>
                        <Button
                            variant="primary"
                            disabled={busy || !passphrase.trim()}
                            onClick={handleDerivePassphrase}
                        >
                            Aktivieren
                        </Button>
                    </div>

                    <Divider className={Margins.bottom16} />

                    <Heading className={Margins.bottom8}>Option B: Zufälliger 256-Bit-Schlüssel (maximale Entropie)</Heading>
                    <div className={cl("row", Margins.bottom16)}>
                        <Button variant="secondary" disabled={busy} onClick={() => void handleGenerateRandomChannelKey(false)}>
                            Neuen 256-Bit-Schlüssel generieren & Token kopieren
                        </Button>
                    </div>

                    <Heading className={Margins.bottom8}>Option C: Einladungs-Token importieren</Heading>
                    <div className={cl("row")}>
                        <div className={cl("grow")}>
                            <TextInput
                                value={inviteTokenInput}
                                onChange={setInviteTokenInput}
                                placeholder="e2ee2-chan:123456789:…"
                            />
                        </div>
                        <Button
                            variant="primary"
                            disabled={!inviteTokenInput.trim()}
                            onClick={handleImportInviteToken}
                        >
                            Importieren
                        </Button>
                    </div>
                </div>
            )}

            {tab === "manage" && (
                <div>
                    <Heading className={Margins.bottom8}>Hybrid-PQ Kontakte ({allPeers.length})</Heading>
                    {allPeers.length === 0 ? (
                        <Paragraph className={Margins.bottom16}>
                            Noch keine Kontakte. Öffne eine DM und klicke das Schloss-Icon in der Chatleiste.
                        </Paragraph>
                    ) : (
                        <div className={cl("list", Margins.bottom16)}>
                            {allPeers.map(p => {
                                const u = UserStore.getUser(p.userId);
                                const active = isDmEncryptionActive(p.userId, autoEncryptKnownPeers);
                                return (
                                    <div key={p.userId} className={cl("list-item")}>
                                        <div>
                                            <strong>{u?.globalName || u?.username || p.username || p.userId}</strong>
                                            <div className={cl("muted")}>Sicherheitsnummer: {p.safetyNumber}</div>
                                        </div>
                                        <div className={cl("row")}>
                                            <Button
                                                size="xs"
                                                variant={active ? "positive" : "secondary"}
                                                onClick={() => void setPeerEncryptionOverride(p.userId, !active)}
                                            >
                                                {active ? "Aktiv" : "Pausiert"}
                                            </Button>
                                            <Button
                                                size="xs"
                                                variant="dangerSecondary"
                                                onClick={() => void removePeer(p.userId)}
                                            >
                                                Entfernen
                                            </Button>
                                        </div>
                                    </div>
                                );
                            })}
                        </div>
                    )}

                    <Divider className={Margins.bottom16} />

                    <Heading className={Margins.bottom8}>Ausgewählte verschlüsselte Channels ({allChannels.length})</Heading>
                    {allChannels.length === 0 ? (
                        <Paragraph>
                            Noch keine Channels konfiguriert. Rechtsklicke einen Channel oder öffne ihn und klicke auf das Schloss-Icon.
                        </Paragraph>
                    ) : (
                        <div className={cl("list")}>
                            {allChannels.map(ch => {
                                const cObj = ChannelStore.getChannel(ch.channelId);
                                const label = cObj?.name ? `#${cObj.name}` : (ch.channelName ? `#${ch.channelName}` : ch.channelId);
                                return (
                                    <div key={ch.channelId} className={cl("list-item")}>
                                        <div>
                                            <strong>{label}</strong>
                                            <div className={cl("muted")}>ID: {ch.channelId} • Key-ID: {ch.keyId}</div>
                                        </div>
                                        <div className={cl("row")}>
                                            <Button
                                                size="xs"
                                                variant={ch.enabled ? "positive" : "secondary"}
                                                onClick={() => void setChannelEnabled(ch.channelId, !ch.enabled)}
                                            >
                                                {ch.enabled ? "Aktiv" : "Pausiert"}
                                            </Button>
                                            <Button
                                                size="xs"
                                                variant="dangerSecondary"
                                                onClick={() => void removeChannelKey(ch.channelId)}
                                            >
                                                Löschen
                                            </Button>
                                        </div>
                                    </div>
                                );
                            })}
                        </div>
                    )}
                </div>
            )}

            {tab === "identity" && (
                <div>
                    <Heading className={Margins.bottom8}>Deine Hybrid-PQ Identität (ECDH P-384 + ML-KEM-768)</Heading>
                    <div className={cl("card", Margins.bottom16)}>
                        <div className={cl("card-label")}>Dein Identitäts-Fingerprint (SHA-512)</div>
                        <code className={cl("code-block")}>{myFingerprint}</code>
                    </div>

                    <div className={cl("row", Margins.bottom16)}>
                        <Button
                            size="small"
                            variant="primary"
                            onClick={() => {
                                navigator.clipboard?.writeText(exportBackupJson());
                                showE2eeToast("Komplettes PQ-Backup (JSON) in Zwischenablage kopiert!", "success");
                            }}
                        >
                            Backup exportieren (JSON)
                        </Button>
                        <Button
                            size="small"
                            variant="dangerSecondary"
                            onClick={async () => {
                                await regenerateIdentity();
                                showE2eeToast("Neue Hybrid-PQ Identität generiert. Sende deinen Kontakten einen neuen Handshake.");
                            }}
                        >
                            Neue Identität generieren
                        </Button>
                    </div>

                    <Divider className={Margins.bottom16} />

                    <Heading className={Margins.bottom8}>Backup wiederherstellen</Heading>
                    <Paragraph className={Margins.bottom8}>
                        Füge dein exportiertes E2EE-v2 JSON-Backup ein, um Identität, Kontakte und Channel-Schlüssel wiederherzustellen.
                    </Paragraph>
                    <div className={cl("row")}>
                        <div className={cl("grow")}>
                            <TextInput
                                value={backupInput}
                                onChange={setBackupInput}
                                placeholder='{"version":2,"identity":…}'
                            />
                        </div>
                        <Button
                            variant="primary"
                            disabled={!backupInput.trim()}
                            onClick={async () => {
                                try {
                                    const res = await importBackupJson(backupInput);
                                    setBackupInput("");
                                    showE2eeToast(
                                        `Backup geladen: ${res.peers} Kontakte, ${res.channels} Channels`,
                                        "success"
                                    );
                                } catch (err) {
                                    showE2eeToast(String(err), "critical");
                                }
                            }}
                        >
                            Importieren
                        </Button>
                    </div>
                </div>
            )}
        </Modal>
    );
}

export function openE2eeModal(channel?: Channel | null) {
    openModal(props => <E2eeModalContent rootProps={props} channel={channel} />);
}
