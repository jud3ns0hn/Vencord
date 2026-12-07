/*
 * Vencord Plugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * Interactive modal for Hybrid PQ DM handshake, channel encryption/rotation, peer/channel management, and backup.
 */

import { Button } from "@components/Button";
import { Divider } from "@components/Divider";
import { FormSwitch } from "@components/FormSwitch";
import { Heading } from "@components/Heading";
import { Margins } from "@components/margins";
import { Paragraph } from "@components/Paragraph";
import { classes } from "@utils/misc";
import { Channel, RenderModalProps } from "@vencord/discord-types";
import { ChannelStore, Modal, openModal, TextInput, useEffect, UserStore, useState } from "@webpack/common";

import { encryptAndSendFiles } from "../attachments";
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

    const handlePickAndSendEncryptedFiles = () => {
        if (!channel) return;
        const input = document.createElement("input");
        input.type = "file";
        input.multiple = true;
        input.onchange = async () => {
            const files = Array.from(input.files ?? []);
            if (files.length === 0) return;
            setBusy(true);
            try {
                showE2eeToast(`🔒 Encrypting & uploading ${files.length} file(s)…`);
                await encryptAndSendFiles({ channelId: channel.id, files });
                showE2eeToast("🛡️ Encrypted file(s) sent!", "success");
            } catch (err) {
                showE2eeToast(`Upload failed: ${String(err)}`, "critical");
            } finally {
                setBusy(false);
            }
        };
        input.click();
    };

    const handleSendHandshake = async () => {
        if (!channel) return;
        setBusy(true);
        try {
            await sendHandshake(channel.id);
            showE2eeToast("🛡️ Hybrid PQ handshake (ECDH P-384 + ML-KEM-768) sent!", "success");
        } catch (err) {
            showE2eeToast(`Failed to send handshake: ${String(err)}`, "critical");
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
            showE2eeToast(`🛡️ Channel key set (PBKDF2-SHA512 • Key ID: ${rec.keyId})`, "success");
        } catch (err) {
            showE2eeToast(`Error: ${String(err)}`, "critical");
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
                    ? `🔄 Channel key rotated (${rec.keyId}) & new token copied! Old messages remain readable.`
                    : `🛡️ 256-bit channel key generated (${rec.keyId}) & token copied!`,
                "success"
            );
        } catch (err) {
            showE2eeToast(`Error: ${String(err)}`, "critical");
        } finally {
            setBusy(false);
        }
    };

    const handleImportInviteToken = async () => {
        const parsed = parseChannelInviteToken(inviteTokenInput);
        if (!parsed) {
            showE2eeToast("Invalid token format (expected: e2ee2-chan:<channelId>:<key>)", "critical");
            return;
        }
        const targetChan = ChannelStore.getChannel(parsed.channelId);
        const rec = await upsertChannelKey(parsed.channelId, parsed.keyB64, {
            channelName: targetChan?.name,
            enabled: true
        });
        setInviteTokenInput("");
        showE2eeToast(`🛡️ Key imported for #${targetChan?.name || parsed.channelId} (${rec.keyId})`, "success");
    };

    return (
        <Modal
            {...rootProps}
            title="🛡️ Post-Quantum End-to-End Encryption (E2EE v2)"
            size="md"
        >
            <div className={classes(cl("card"), Margins.bottom16)}>
                <div className={cl("card-label")}>Active Crypto Suite</div>
                <div className={cl("muted")}>{PROTOCOL_SUITE_LABEL}</div>
                <div className={cl("muted")}>Per-Message HKDF-SHA512 • 32-Byte Bucket Padding • AAD Binding</div>
            </div>

            <div className={cl("tabs")}>
                {channel && (
                    <Button
                        size="small"
                        variant={tab === "current" ? "primary" : "secondary"}
                        onClick={() => setTab("current")}
                    >
                        Current Chat
                    </Button>
                )}
                <Button
                    size="small"
                    variant={tab === "manage" ? "primary" : "secondary"}
                    onClick={() => setTab("manage")}
                >
                    Contacts & Channels ({allPeers.length + allChannels.length})
                </Button>
                <Button
                    size="small"
                    variant={tab === "identity" ? "primary" : "secondary"}
                    onClick={() => setTab("identity")}
                >
                    Identity & Backup
                </Button>
            </div>

            <Divider className={Margins.bottom16} />

            {tab === "current" && channel && dm && (
                <div>
                    <Heading className={Margins.bottom8}>
                        1:1 DM with {peerUser?.globalName || peerUser?.username || peer?.username || peerId}
                    </Heading>

                    {peer ? (
                        <>
                            <Paragraph className={Margins.bottom16}>
                                Status: <strong>{dmActive ? "🛡️ Active (Hybrid PQ: ECDH P-384 + ML-KEM-768)" : "🔓 Paused"}</strong>
                            </Paragraph>

                            <FormSwitch
                                title="Encrypt messages in this DM"
                                description="Every message derives a unique HKDF-SHA512 AES-256-GCM key with 32-byte length padding."
                                value={dmActive}
                                onChange={v => {
                                    if (peerId) void setPeerEncryptionOverride(peerId, v);
                                }}
                                hideBorder
                            />

                            <div className={classes(cl("card"), Margins.top8, Margins.bottom16)}>
                                <div className={cl("card-label")}>Shared Safety Number (compare out-of-band to verify no MITM)</div>
                                <code className={cl("code-block")}>{peer.safetyNumber}</code>
                            </div>

                            <div className={classes(cl("row"), Margins.bottom16)}>
                                <Button size="small" variant="primary" disabled={busy || !dmActive} onClick={handlePickAndSendEncryptedFiles}>
                                    📎 Send Encrypted Image / GIF / File
                                </Button>
                                <Button size="small" variant="secondary" disabled={busy} onClick={handleSendHandshake}>
                                    🔄 Rotate Key (New PQ Handshake)
                                </Button>
                                <Button
                                    size="small"
                                    variant="dangerSecondary"
                                    onClick={async () => {
                                        if (peerId) {
                                            await removePeer(peerId);
                                            showE2eeToast("Session & key removed.");
                                        }
                                    }}
                                >
                                    Remove
                                </Button>
                            </div>

                            {allChannels.length > 0 && (
                                <>
                                    <Divider className={Margins.bottom16} />
                                    <Heading className={Margins.bottom8}>
                                        Share Channel Key over this PQ DM
                                    </Heading>
                                    <Paragraph className={Margins.bottom8}>
                                        Sends the selected channel key encrypted with your Hybrid PQ 1:1 DM session.
                                    </Paragraph>
                                    <div className={cl("list")}>
                                        {allChannels.map(ch => {
                                            const cObj = ChannelStore.getChannel(ch.channelId);
                                            const label = cObj?.name ? `#${cObj.name}` : (ch.channelName ? `#${ch.channelName}` : ch.channelId);
                                            return (
                                                <div key={ch.channelId} className={cl("list-item")}>
                                                    <div>
                                                        <strong>{label}</strong>
                                                        <div className={cl("muted")}>Key ID: {ch.keyId}</div>
                                                    </div>
                                                    <Button
                                                        size="xs"
                                                        variant="primary"
                                                        disabled={busy}
                                                        onClick={async () => {
                                                            setBusy(true);
                                                            try {
                                                                await shareChannelKeyWithPeerInDm(channel.id, ch.channelId);
                                                                showE2eeToast(`Channel key for ${label} shared securely!`, "success");
                                                            } catch (err) {
                                                                showE2eeToast(String(err), "critical");
                                                            } finally {
                                                                setBusy(false);
                                                            }
                                                        }}
                                                    >
                                                        Send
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
                                No Hybrid PQ session exists with this contact yet. Send a handshake (ECDH P-384 + ML-KEM-768) — if they have the plugin enabled, their client will automatically respond!
                            </Paragraph>
                            <Button variant="primary" disabled={busy} onClick={handleSendHandshake}>
                                🛡️ Send Post-Quantum Handshake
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
                                title="Encryption active in this channel"
                                description={`256-bit PQ-safe • Active Key ID: ${channelRecord.keyId}`}
                                value={channelActive}
                                onChange={v => void setChannelEnabled(channel.id, v)}
                                hideBorder
                            />

                            <div className={classes(cl("row"), Margins.top8, Margins.bottom16)}>
                                <Button
                                    size="small"
                                    variant="positive"
                                    disabled={busy || !channelActive}
                                    onClick={handlePickAndSendEncryptedFiles}
                                >
                                    📎 Send Encrypted Image / GIF / File
                                </Button>
                                <Button
                                    size="small"
                                    variant="primary"
                                    onClick={() => {
                                        const token = formatChannelInviteToken(channel.id, channelRecord.keyB64);
                                        navigator.clipboard?.writeText(token);
                                        showE2eeToast("Channel invite token copied!", "success");
                                    }}
                                >
                                    Copy Invite Token
                                </Button>
                                <Button
                                    size="small"
                                    variant="secondary"
                                    disabled={busy}
                                    onClick={() => void handleGenerateRandomChannelKey(true)}
                                >
                                    🔄 Rotate Key
                                </Button>
                                <Button
                                    size="small"
                                    variant="dangerSecondary"
                                    onClick={async () => {
                                        await removeChannelKey(channel.id);
                                        showE2eeToast("Channel key deleted.");
                                    }}
                                >
                                    Delete
                                </Button>
                            </div>
                            <Divider className={Margins.bottom16} />
                        </>
                    ) : (
                        <Paragraph className={Margins.bottom16}>
                            This channel is not encrypted yet. Set a shared passphrase or generate a random 256-bit key (128-bit post-quantum security).
                        </Paragraph>
                    )}

                    <Heading className={Margins.bottom8}>Option A: Shared Passphrase (PBKDF2-SHA512 • 600k)</Heading>
                    <Paragraph className={Margins.bottom8}>
                        Everyone in this channel who enters the same passphrase derives the exact same 256-bit key locally.
                    </Paragraph>
                    <div className={classes(cl("row"), Margins.bottom16)}>
                        <div className={cl("grow")}>
                            <TextInput
                                type="password"
                                value={passphrase}
                                onChange={setPassphrase}
                                placeholder="Enter strong secret passphrase…"
                            />
                        </div>
                        <Button
                            variant="primary"
                            disabled={busy || !passphrase.trim()}
                            onClick={handleDerivePassphrase}
                        >
                            Enable
                        </Button>
                    </div>

                    <Divider className={Margins.bottom16} />

                    <Heading className={Margins.bottom8}>Option B: Random 256-Bit Key (Maximum Entropy)</Heading>
                    <div className={classes(cl("row"), Margins.bottom16)}>
                        <Button variant="secondary" disabled={busy} onClick={() => void handleGenerateRandomChannelKey(false)}>
                            Generate New 256-Bit Key & Copy Token
                        </Button>
                    </div>

                    <Heading className={Margins.bottom8}>Option C: Import Invite Token</Heading>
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
                            Import
                        </Button>
                    </div>
                </div>
            )}

            {tab === "manage" && (
                <div>
                    <Heading className={Margins.bottom8}>Hybrid PQ Contacts ({allPeers.length})</Heading>
                    {allPeers.length === 0 ? (
                        <Paragraph className={Margins.bottom16}>
                            No contacts yet. Open a DM and click the lock icon in the chat bar (or run /e2ee-handshake).
                        </Paragraph>
                    ) : (
                        <div className={classes(cl("list"), Margins.bottom16)}>
                            {allPeers.map(p => {
                                const u = UserStore.getUser(p.userId);
                                const active = isDmEncryptionActive(p.userId, autoEncryptKnownPeers);
                                return (
                                    <div key={p.userId} className={cl("list-item")}>
                                        <div>
                                            <strong>{u?.globalName || u?.username || p.username || p.userId}</strong>
                                            <div className={cl("muted")}>Safety Number: {p.safetyNumber}</div>
                                        </div>
                                        <div className={cl("row")}>
                                            <Button
                                                size="xs"
                                                variant={active ? "positive" : "secondary"}
                                                onClick={() => void setPeerEncryptionOverride(p.userId, !active)}
                                            >
                                                {active ? "Active" : "Paused"}
                                            </Button>
                                            <Button
                                                size="xs"
                                                variant="dangerSecondary"
                                                onClick={() => void removePeer(p.userId)}
                                            >
                                                Remove
                                            </Button>
                                        </div>
                                    </div>
                                );
                            })}
                        </div>
                    )}

                    <Divider className={Margins.bottom16} />

                    <Heading className={Margins.bottom8}>Selected Encrypted Channels ({allChannels.length})</Heading>
                    {allChannels.length === 0 ? (
                        <Paragraph>
                            No channels configured yet. Right-click a channel or click the lock icon inside any channel.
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
                                            <div className={cl("muted")}>ID: {ch.channelId} • Key ID: {ch.keyId}</div>
                                        </div>
                                        <div className={cl("row")}>
                                            <Button
                                                size="xs"
                                                variant={ch.enabled ? "positive" : "secondary"}
                                                onClick={() => void setChannelEnabled(ch.channelId, !ch.enabled)}
                                            >
                                                {ch.enabled ? "Active" : "Paused"}
                                            </Button>
                                            <Button
                                                size="xs"
                                                variant="dangerSecondary"
                                                onClick={() => void removeChannelKey(ch.channelId)}
                                            >
                                                Delete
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
                    <Heading className={Margins.bottom8}>Your Hybrid PQ Identity (ECDH P-384 + ML-KEM-768)</Heading>
                    <div className={classes(cl("card"), Margins.bottom16)}>
                        <div className={cl("card-label")}>Identity Fingerprint (SHA-512)</div>
                        <code className={cl("code-block")}>{myFingerprint}</code>
                    </div>

                    <div className={classes(cl("row"), Margins.bottom16)}>
                        <Button
                            size="small"
                            variant="primary"
                            onClick={() => {
                                navigator.clipboard?.writeText(exportBackupJson());
                                showE2eeToast("Full PQ backup (JSON) copied to clipboard!", "success");
                            }}
                        >
                            Export Backup (JSON)
                        </Button>
                        <Button
                            size="small"
                            variant="dangerSecondary"
                            onClick={async () => {
                                await regenerateIdentity();
                                showE2eeToast("New Hybrid PQ identity generated. Send a new handshake to your contacts.");
                            }}
                        >
                            Regenerate Identity
                        </Button>
                    </div>

                    <Divider className={Margins.bottom16} />

                    <Heading className={Margins.bottom8}>Restore Backup</Heading>
                    <Paragraph className={Margins.bottom8}>
                        Paste your exported E2EE v2 JSON backup to restore your identity, contacts, and channel keys.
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
                                        `Backup restored: ${res.peers} contacts, ${res.channels} channels`,
                                        "success"
                                    );
                                } catch (err) {
                                    showE2eeToast(String(err), "critical");
                                }
                            }}
                        >
                            Import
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
