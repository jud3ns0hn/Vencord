/*
 * Vencord Plugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * Message accessory component that decrypts DM2, CH2, CHKEY2, HELLO, and ACK packets.
 */

import { Button } from "@components/Button";
import { sendMessage } from "@utils/discord";
import { Message, MessageAttachment } from "@vencord/discord-types";
import { ChannelStore, ContextMenuApi, Menu, MessageStore, useEffect, useRef, UserStore, useState } from "@webpack/common";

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

function isMessageEncrypted(msg: Message | undefined): boolean {
    if (!msg) return false;
    return Boolean(
        parseWirePacket(msg.content)
        || msg.attachments?.some(att => isEncryptedAttachmentName(att.filename))
    );
}

/**
 * Returns true if this message is visually grouped under an earlier message from the same
 * author (no own username header) whose encryption status differs from this message's status.
 */
function differsFromGroupHeader(message: Message): boolean {
    if (message.type !== 0) return false; // Replies always render their own header
    const msgs: Message[] | undefined = (MessageStore.getMessages(message.channel_id) as any)?._array;
    if (!msgs || msgs.length < 2) return false;

    const idx = msgs.findIndex(m => m.id === message.id);
    if (idx <= 0) return false;

    const GROUP_WINDOW_MS = 7 * 60 * 1000;
    const toMs = (ts: any) => (ts instanceof Date ? ts.getTime() : typeof ts?.valueOf === "function" ? Number(ts.valueOf()) : Number(ts) || 0);

    // Walk back to the first message of the current Discord message group
    let headIdx = idx;
    while (headIdx > 0) {
        const cur = msgs[headIdx];
        const prev = msgs[headIdx - 1];
        if (!prev || prev.author?.id !== cur.author?.id) break;
        if (cur.type !== 0) break;
        if (toMs(cur.timestamp) - toMs(prev.timestamp) > GROUP_WINDOW_MS) break;
        headIdx--;
    }

    if (headIdx === idx) return false; // This message IS the group header
    return isMessageEncrypted(msgs[headIdx]) !== isMessageEncrypted(message);
}

export function DecryptedAccessory({ message }: { message: Message; }) {
    const { onlyShowDecrypted, showUnencryptedBadge } = settings.use(["onlyShowDecrypted", "showUnencryptedBadge"]);
    const rootRef = useRef<HTMLDivElement>(null);
    const packet = parseWirePacket(message.content);
    const encryptedAttachments = (message.attachments ?? []).filter(att => isEncryptedAttachmentName(att.filename));
    const [textReady, setTextReady] = useState(false);
    const statusChangedInGroup = differsFromGroupHeader(message);

    // Hide raw [E2EE2:...] ciphertext & raw .e2ee.bin attachment cards when onlyShowDecrypted is enabled
    useEffect(() => {
        const root = rootRef.current;
        if (!root) return;

        const hiddenEls: HTMLElement[] = [];
        const hideEl = (el: HTMLElement | null) => {
            if (!el) return;
            el.classList.add(cl("hidden-raw"));
            hiddenEls.push(el);
        };

        if (onlyShowDecrypted) {
            if (packet && textReady) {
                const rawContent = document.getElementById(`message-content-${message.id}`);
                hideEl(rawContent);
            }

            if (encryptedAttachments.length > 0) {
                const accessories = document.getElementById(`message-accessories-${message.id}`);
                if (accessories) {
                    for (const child of Array.from(accessories.children)) {
                        const el = child as HTMLElement;
                        if (el === root || el.contains(root) || root.contains(el)) continue;
                        if (el.textContent?.toLowerCase().includes(".e2ee.bin")) {
                            hideEl(el);
                        }
                    }
                }
            }
        }

        return () => {
            for (const el of hiddenEls) {
                el.classList.remove(cl("hidden-raw"));
            }
        };
    }, [onlyShowDecrypted, message.id, Boolean(packet), textReady, encryptedAttachments.length]);

    // Unencrypted follow-up grouped under an encrypted header -> show explicit red Unencrypted badge
    if (!packet && encryptedAttachments.length === 0) {
        if (!showUnencryptedBadge || !statusChangedInGroup) return null;
        const channel = ChannelStore.getChannel(message.channel_id);
        return (
            <div className={cl("inline-status-row")}>
                <span
                    role="button"
                    tabIndex={0}
                    className={cl("msg-badge", "msg-badge-unencrypted", "inline-badge")}
                    onClick={() => openE2eeModal(channel)}
                >
                    <span>🔓 Unencrypted</span>
                </span>
            </div>
        );
    }

    return (
        <div ref={rootRef} className={cl("root")}>
            {statusChangedInGroup && onlyShowDecrypted && (
                <div className={cl("inline-status-row")}>
                    <span
                        role="button"
                        tabIndex={0}
                        className={cl("msg-badge", "msg-badge-decrypted", "inline-badge")}
                        onClick={() => openE2eeModal(ChannelStore.getChannel(message.channel_id))}
                    >
                        <LockIcon width={11} height={11} />
                        <span>{encryptedAttachments.length > 0 ? "E2EE File" : "E2EE"}</span>
                    </span>
                </div>
            )}
            {packet && (
                <DecryptedAccessoryInner
                    message={message}
                    packet={packet}
                    onlyShowDecrypted={onlyShowDecrypted}
                    onReadyChange={setTextReady}
                />
            )}
            {encryptedAttachments.map(att => (
                <DecryptedAttachmentCard
                    key={att.id}
                    attachment={att}
                    channelId={message.channel_id}
                    authorId={message.author?.id}
                    onlyShowDecrypted={onlyShowDecrypted}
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

/**
 * Pure top-level DOM lightbox mounted directly on document.body so Discord's modal
 * layers/transforms can never swallow or hide the right-click Copy/Save context menu.
 */
function openNativeMediaLightbox(view: DecryptedAttachmentView, kind: "image" | "video") {
    // Remove any existing lightbox first
    document.querySelectorAll(".vc-e2ee-overlay, .vc-e2ee-ctx-menu").forEach(el => el.remove());

    let zoomed = false;
    let menuEl: HTMLDivElement | null = null;

    const closeMenu = () => {
        if (menuEl) {
            menuEl.remove();
            menuEl = null;
        }
    };

    const closeAll = () => {
        closeMenu();
        overlay.remove();
        window.removeEventListener("keydown", onKeyDown, true);
        window.removeEventListener("mousedown", onWindowMouseDown, true);
    };

    const onKeyDown = (ev: KeyboardEvent) => {
        if (ev.key === "Escape") {
            ev.preventDefault();
            ev.stopPropagation();
            if (menuEl) closeMenu();
            else closeAll();
        }
    };

    const onWindowMouseDown = (ev: MouseEvent) => {
        if (menuEl && !menuEl.contains(ev.target as Node) && ev.button === 0) {
            closeMenu();
        }
    };

    const overlay = document.createElement("div");
    overlay.className = cl("overlay");
    overlay.addEventListener("click", () => {
        if (menuEl) closeMenu();
        else closeAll();
    });
    overlay.addEventListener("contextmenu", ev => {
        ev.preventDefault();
        closeMenu();
    });

    const content = document.createElement("div");
    content.className = cl("lightbox-content");
    content.addEventListener("click", ev => {
        ev.stopPropagation();
        if (menuEl) closeMenu();
    });

    const openContextMenuAt = (ev: MouseEvent) => {
        ev.preventDefault();
        ev.stopPropagation();
        closeMenu();

        const menu = document.createElement("div");
        menu.className = cl("ctx-menu");
        const x = Math.max(8, Math.min(ev.clientX, window.innerWidth - 185));
        const y = Math.max(8, Math.min(ev.clientY, window.innerHeight - 135));
        menu.style.left = `${x}px`;
        menu.style.top = `${y}px`;
        menu.addEventListener("mousedown", e => e.stopPropagation());
        menu.addEventListener("click", e => e.stopPropagation());
        menu.addEventListener("contextmenu", e => e.preventDefault());

        const addItem = (label: string, onClick: () => void) => {
            const btn = document.createElement("button");
            btn.type = "button";
            btn.className = cl("ctx-item");
            btn.textContent = label;
            btn.addEventListener("click", () => {
                closeMenu();
                onClick();
            });
            menu.appendChild(btn);
        };

        if (kind === "image") {
            addItem("Copy Image", () => void copyDecryptedImage(view));
        }
        addItem(kind === "image" ? "Save Image" : "Save Video", () => saveDecryptedFile(view));
        if (kind === "image") {
            addItem(zoomed ? "Fit to Screen" : "Zoom", () => {
                toggleZoom();
            });
        }

        document.body.appendChild(menu);
        menuEl = menu;
    };

    const toggleZoom = () => {
        if (!(mediaEl instanceof HTMLImageElement)) return;
        zoomed = !zoomed;
        mediaEl.classList.toggle(cl("lightbox-img-zoomed"), zoomed);
        if (zoomed) {
            const baseW = mediaEl.clientWidth || mediaEl.naturalWidth || 600;
            const targetW = Math.max(Math.round(baseW * 1.85), Math.round((mediaEl.naturalWidth || baseW) * 1.5));
            mediaEl.style.width = `${targetW}px`;
            mediaEl.style.height = "auto";
        } else {
            mediaEl.style.width = "";
            mediaEl.style.height = "";
        }
    };

    let mediaEl: HTMLElement;
    if (kind === "image") {
        const img = document.createElement("img");
        img.src = view.blobUrl;
        img.alt = view.name;
        img.className = cl("lightbox-img");
        img.addEventListener("click", ev => {
            ev.stopPropagation();
            if (menuEl) {
                closeMenu();
                return;
            }
            toggleZoom();
        });
        img.addEventListener("contextmenu", openContextMenuAt);
        mediaEl = img;
    } else {
        const video = document.createElement("video");
        video.src = view.blobUrl;
        video.controls = true;
        video.autoplay = true;
        video.className = cl("lightbox-video");
        video.addEventListener("contextmenu", openContextMenuAt);
        mediaEl = video;
    }

    content.addEventListener("contextmenu", openContextMenuAt);
    content.appendChild(mediaEl);
    overlay.appendChild(content);
    document.body.appendChild(overlay);

    window.addEventListener("keydown", onKeyDown, true);
    window.addEventListener("mousedown", onWindowMouseDown, true);
}

function DecryptedAttachmentCard({
    attachment,
    channelId,
    authorId,
    onlyShowDecrypted
}: {
    attachment: MessageAttachment;
    channelId: string;
    authorId?: string;
    onlyShowDecrypted: boolean;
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
        openNativeMediaLightbox(view, kind);
    };

    if (onlyShowDecrypted && (isImage || isVideo || isAudio)) {
        return (
            <div className={cl("seamless-media")}>
                {isImage && (
                    <img
                        src={view.blobUrl}
                        alt={view.name}
                        className={cl("media-img", "media-seamless")}
                        onClick={() => openMediaLightbox("image")}
                        onContextMenu={e => openMediaContextMenu(e, true)}
                    />
                )}
                {isVideo && (
                    <video
                        src={view.blobUrl}
                        controls
                        className={cl("media-video", "media-seamless")}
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

function DecryptedAccessoryInner({
    message,
    packet,
    onlyShowDecrypted,
    onReadyChange
}: {
    message: Message;
    packet: WirePacket;
    onlyShowDecrypted: boolean;
    onReadyChange: (ready: boolean) => void;
}) {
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

    useEffect(() => {
        const ready = result.status === "decrypted" || result.status === "handshake" || result.status === "chkey_invite";
        onReadyChange(ready);
    }, [result.status, onReadyChange]);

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

    if (onlyShowDecrypted) {
        return (
            <div className={cl("seamless-text")}>
                {result.plaintext}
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
