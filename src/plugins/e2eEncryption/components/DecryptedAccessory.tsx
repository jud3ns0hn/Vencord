/*
 * Vencord Plugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * Message accessory component that decrypts DM2, CH2, CHKEY2, HELLO, and ACK packets.
 */

import { Button } from "@components/Button";
import { sendMessage } from "@utils/discord";
import { Message, MessageAttachment } from "@vencord/discord-types";
import { ChannelStore, ContextMenuApi, Menu, openModal, useEffect, UserStore, useState } from "@webpack/common";

import { decryptAttachmentWithCache, DecryptedAttachmentView, formatBytes } from "../attachments";
import {
    ChannelKeyInvitePayload,
    computeIdentityFingerprint,
    decryptChannelKeyInvite,
    decryptChannelMessage,
    decryptDmMessage,
    isEncryptedAttachmentName,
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
    const encryptedAttachments = (message.attachments ?? []).filter(att => isEncryptedAttachmentName(att.filename));

    if (!packet && encryptedAttachments.length === 0) return null;

    return (
        <div>
            {packet && <DecryptedAccessoryInner message={message} packet={packet} />}
            {encryptedAttachments.map(att => (
                <DecryptedAttachmentCard
                    key={att.id}
                    attachment={att}
                    channelId={message.channel_id}
                    authorId={message.author?.id}
                />
            ))}
        </div>
    );
}

async function copyDecryptedImage(view: DecryptedAttachmentView) {
    try {
        const res = await fetch(view.blobUrl);
        const blob = await res.blob();
        const rawBytes = new Uint8Array(await blob.arrayBuffer());

        // Prefer Discord Desktop's native clipboard image copier when available
        const nativeCopy = (window as any).DiscordNative?.clipboard?.copyImage;
        if (typeof nativeCopy === "function") {
            nativeCopy(rawBytes, view.name);
            showE2eeToast("Image copied to clipboard!", "success");
            return;
        }

        // Web Clipboard API requires PNG
        let pngBlob: Blob = blob;
        if (blob.type !== "image/png") {
            const bitmap = await createImageBitmap(blob);
            const canvas = document.createElement("canvas");
            canvas.width = bitmap.width;
            canvas.height = bitmap.height;
            const ctx = canvas.getContext("2d");
            ctx?.drawImage(bitmap, 0, 0);
            bitmap.close();
            pngBlob = await new Promise<Blob>((resolve, reject) => {
                canvas.toBlob(b => (b ? resolve(b) : reject(new Error("PNG conversion failed"))), "image/png");
            });
        }

        await navigator.clipboard.write([new ClipboardItem({ "image/png": pngBlob })]);
        showE2eeToast("Image copied to clipboard!", "success");
    } catch (err) {
        showE2eeToast(`Failed to copy image: ${String(err)}`, "critical");
    }
}

function saveDecryptedFile(view: DecryptedAttachmentView) {
    const a = document.createElement("a");
    a.href = view.blobUrl;
    a.download = view.name;
    document.body.appendChild(a);
    a.click();
    a.remove();
}

function DecryptedAttachmentCard({
    attachment,
    channelId,
    authorId
}: {
    attachment: MessageAttachment;
    channelId: string;
    authorId?: string;
}) {
    const state = useE2eeState();
    const [view, setView] = useState<DecryptedAttachmentView | null>(null);
    const [error, setError] = useState<string | null>(null);

    useEffect(() => {
        let cancelled = false;
        if (!authorId) {
            setError("Missing author context.");
            return;
        }

        setError(null);
        void decryptAttachmentWithCache({ attachment, channelId, authorId })
            .then(res => {
                if (!cancelled) setView(res);
            })
            .catch(err => {
                if (!cancelled) setError(err instanceof Error ? err.message : String(err));
            });

        return () => { cancelled = true; };
    }, [attachment.id, channelId, authorId, state.peers, state.channels]);

    if (error) {
        return (
            <div className={cl("box", "error")}>
                <div className={cl("header")}>
                    <LockIcon width={14} height={14} />
                    <span>Encrypted file ({attachment.filename}): {error}</span>
                </div>
            </div>
        );
    }

    if (!view) {
        return (
            <div className={cl("box", "loading")}>
                <LockIcon width={14} height={14} />
                <span>Decrypting encrypted attachment…</span>
            </div>
        );
    }

    const isImage = view.mimeType.startsWith("image/");
    const isVideo = view.mimeType.startsWith("video/");
    const isAudio = view.mimeType.startsWith("audio/");

    const openMediaContextMenu = (e: React.MouseEvent, allowPreview: boolean) => {
        e.preventDefault();
        e.stopPropagation();
        ContextMenuApi.openContextMenu(e, () => (
            <Menu.Menu
                navId="vc-e2ee-media-context"
                onClose={ContextMenuApi.closeContextMenu}
                aria-label="Encrypted Media Actions"
            >
                {isImage && (
                    <Menu.MenuItem
                        id="vc-e2ee-copy-image"
                        label="Copy Image"
                        action={() => void copyDecryptedImage(view)}
                    />
                )}
                <Menu.MenuItem
                    id="vc-e2ee-save-file"
                    label={isImage ? "Save Image" : isVideo ? "Save Video" : "Save File"}
                    action={() => saveDecryptedFile(view)}
                />
                {allowPreview && (isImage || isVideo) && (
                    <Menu.MenuItem
                        id="vc-e2ee-open-preview"
                        label="Open Preview"
                        action={() => openMediaLightbox(isImage ? "image" : "video")}
                    />
                )}
            </Menu.Menu>
        ));
    };

    const openMediaLightbox = (kind: "image" | "video") => {
        function LightboxInner({ onClose }: { onClose: () => void; }) {
            const [zoomed, setZoomed] = useState(false);
            const [ctxMenu, setCtxMenu] = useState<{ x: number; y: number; } | null>(null);

            const handleContextMenu = (e: React.MouseEvent) => {
                e.preventDefault();
                e.stopPropagation();
                setCtxMenu({ x: e.clientX, y: e.clientY });
            };

            return (
                <div
                    className={cl("lightbox-backdrop")}
                    onClick={() => {
                        if (ctxMenu) setCtxMenu(null);
                        else onClose();
                    }}
                    onContextMenu={e => {
                        e.preventDefault();
                        setCtxMenu(null);
                    }}
                >
                    <div className={cl("lightbox-content")} onClick={e => {
                        e.stopPropagation();
                        if (ctxMenu) setCtxMenu(null);
                    }}>
                        {kind === "image" ? (
                            <img
                                src={view!.blobUrl}
                                alt={view!.name}
                                className={cl("lightbox-img", zoomed ? "lightbox-img-zoomed" : undefined)}
                                onClick={() => {
                                    if (ctxMenu) setCtxMenu(null);
                                    else setZoomed(z => !z);
                                }}
                                onContextMenu={handleContextMenu}
                            />
                        ) : (
                            <video
                                src={view!.blobUrl}
                                controls
                                autoPlay
                                className={cl("lightbox-video")}
                                onContextMenu={handleContextMenu}
                            />
                        )}
                        <div className={cl("lightbox-footer")}>
                            <span>{view!.name} ({formatBytes(view!.size)})</span>
                            <div className={cl("row")}>
                                {kind === "image" && (
                                    <>
                                        <button type="button" className={cl("copy-btn")} onClick={() => void copyDecryptedImage(view!)}>
                                            Copy Image
                                        </button>
                                        <button type="button" className={cl("copy-btn")} onClick={() => setZoomed(z => !z)}>
                                            {zoomed ? "Fit to Screen" : "Zoom"}
                                        </button>
                                    </>
                                )}
                                <button type="button" className={cl("copy-btn")} onClick={() => saveDecryptedFile(view!)}>
                                    Save
                                </button>
                                <button type="button" className={cl("copy-btn")} onClick={onClose}>
                                    Close
                                </button>
                            </div>
                        </div>
                    </div>
                    {ctxMenu && (
                        <div
                            className={cl("ctx-menu")}
                            style={{ left: ctxMenu.x, top: ctxMenu.y }}
                            onClick={e => e.stopPropagation()}
                        >
                            {kind === "image" && (
                                <button
                                    type="button"
                                    className={cl("ctx-item")}
                                    onClick={() => {
                                        setCtxMenu(null);
                                        void copyDecryptedImage(view!);
                                    }}
                                >
                                    Copy Image
                                </button>
                            )}
                            <button
                                type="button"
                                className={cl("ctx-item")}
                                onClick={() => {
                                    setCtxMenu(null);
                                    saveDecryptedFile(view!);
                                }}
                            >
                                {kind === "image" ? "Save Image" : "Save Video"}
                            </button>
                            {kind === "image" && (
                                <button
                                    type="button"
                                    className={cl("ctx-item")}
                                    onClick={() => {
                                        setCtxMenu(null);
                                        setZoomed(z => !z);
                                    }}
                                >
                                    {zoomed ? "Fit to Screen" : "Zoom"}
                                </button>
                            )}
                        </div>
                    )}
                </div>
            );
        }

        openModal(modalProps => <LightboxInner onClose={modalProps.onClose} />);
    };

    return (
        <div className={cl("box", "decrypted")}>
            <div className={cl("header")}>
                <LockIcon width={13} height={13} />
                <span>
                    Post-Quantum Encrypted {isImage ? "Image / GIF" : isVideo ? "Video" : isAudio ? "Audio" : "File"} • {view.name} ({formatBytes(view.size)})
                </span>
                {isVideo && (
                    <button
                        type="button"
                        className={cl("copy-btn")}
                        onClick={() => openMediaLightbox("video")}
                    >
                        Expand
                    </button>
                )}
                <a
                    href={view.blobUrl}
                    download={view.name}
                    className={cl("copy-btn")}
                >
                    Download
                </a>
            </div>
            {isImage && (
                <img
                    src={view.blobUrl}
                    alt={view.name}
                    className={cl("media-img")}
                    onClick={() => openMediaLightbox("image")}
                    onContextMenu={e => openMediaContextMenu(e, true)}
                />
            )}
            {isVideo && (
                <video
                    src={view.blobUrl}
                    controls
                    className={cl("media-video")}
                    onContextMenu={e => openMediaContextMenu(e, true)}
                />
            )}
            {isAudio && (
                <audio
                    src={view.blobUrl}
                    controls
                    className={cl("media-audio")}
                />
            )}
        </div>
    );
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
                if (!cancelled) setResult({ status: "error", reason: "User context unavailable." });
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
                            setResult({ status: "error", reason: "DM encryption packet received outside of a 1:1 DM." });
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
                                reason: "No Hybrid PQ session stored for this contact. Send a handshake via the lock icon or /e2ee-handshake."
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
                            reason: "Decryption failed (wrong session key or tampered message)."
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
                                    ? `Different channel key (message: ${packet.keyId}, local: ${existing.keyId}).`
                                    : "No E2EE key configured for this channel."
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
                        if (!cancelled) setResult({ status: "error", reason: "Channel invite is only valid in 1:1 DMs." });
                        return;
                    }
                    const peerId = getDmPeerId(channel);
                    const candidateKeys = peerId ? getPeerCandidateRootKeys(peerId) : [];
                    if (candidateKeys.length === 0) {
                        if (!cancelled) {
                            setResult({
                                status: "missing_key",
                                scope: "dm",
                                reason: "Hybrid PQ session missing — cannot decrypt channel invite."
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
                        setResult({ status: "error", reason: "Failed to decrypt channel key invite." });
                    }
                }
            } catch {
                if (!cancelled) {
                    setResult({
                        status: "error",
                        reason: "Decryption failed (wrong key or tampered message)."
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
                <span>Decrypting (Hybrid PQ)…</span>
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
                            ? `Hybrid PQ handshake sent (${result.kind} • ECDH P-384 + ML-KEM-768)`
                            : result.keyChanged
                                ? "⚠️ Contact sent a new Hybrid PQ identity!"
                                : `Hybrid PQ handshake received (${result.kind} • ECDH P-384 + ML-KEM-768)`}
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
                                showE2eeToast("New Hybrid PQ identity accepted!", "success");
                            }}
                        >
                            Accept New Identity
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
                            ? `Shared Post-Quantum channel key for ${chanLabel}`
                            : `Received Post-Quantum channel key for ${chanLabel}`}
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
                                showE2eeToast(`🛡️ Channel key imported for ${chanLabel}!`, "success");
                            }}
                        >
                            {importedChannel ? "Imported ✓" : "Import Channel Key"}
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
                            Configure E2EE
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
                        {copied ? "Copied ✓" : "Copy"}
                    </button>
                </div>
            )}
            <div className={cl("plaintext")}>{result.plaintext}</div>
        </div>
    );
}
