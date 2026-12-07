/*
 * Vencord Plugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * Encrypted attachment upload (images, GIFs, videos, audio, files) and cached decryption.
 */

import { PluginNative } from "@utils/types";
import { MessageAttachment } from "@vencord/discord-types";
import { ChannelStore, ComponentDispatch, DraftType, FluxDispatcher, RestAPI, UploadManager, UserStore } from "@webpack/common";

const Native = !IS_WEB
    ? (VencordNative?.pluginHelpers?.E2EEncryption as PluginNative<typeof import("./native")> | undefined)
    : undefined;

import {
    decryptFileAttachment,
    encryptChannelMessage,
    encryptDmMessage,
    encryptFileAttachment,
    inspectEncryptedFileHeader,
    isE2eeWireMessage,
    makeOpaqueEncryptedFilename
} from "./crypto";
import { getDmPeerId, isDmChannel, isEncryptionActiveForChannel } from "./protocol";
import { getChannelRecord, getPeer, getPeerCandidateRootKeys, resolveChannelKeyById } from "./storage";

export interface DecryptedAttachmentView {
    name: string;
    mimeType: string;
    size: number;
    blobUrl: string;
    scope: "dm" | "channel";
    keyIdHex: string;
}

const decryptedCache = new Map<string, DecryptedAttachmentView>();
/** Short-lived cache keyed by opaque uploaded filename so the sender sees their own media immediately */
const selfUploadCache = new Map<string, DecryptedAttachmentView>();

export function clearDecryptedAttachmentCache() {
    for (const item of decryptedCache.values()) {
        try {
            URL.revokeObjectURL(item.blobUrl);
        } catch {
            // ignore
        }
    }
    decryptedCache.clear();
    for (const item of selfUploadCache.values()) {
        try {
            URL.revokeObjectURL(item.blobUrl);
        } catch {
            // ignore
        }
    }
    selfUploadCache.clear();
}

export function formatBytes(bytes: number): string {
    if (bytes < 1024) return `${bytes} B`;
    if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
    return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
}

/**
 * Encrypt one or more local Files (images, GIFs, videos, documents) and upload them
 * as opaque `.e2ee.bin` attachments directly via Discord's attachment API.
 * Discord never sees the original image, filename, or MIME type.
 */
export async function encryptAndSendFiles(params: {
    channelId: string;
    files: File[];
    plaintextMessage?: string;
    messageReference?: unknown;
    clearDraft?: boolean;
}): Promise<void> {
    const channel = ChannelStore.getChannel(params.channelId);
    const myId = UserStore.getCurrentUser()?.id;
    if (!channel || !myId) {
        throw new Error("Channel or user context unavailable.");
    }
    if (!isEncryptionActiveForChannel(channel)) {
        throw new Error("E2EE is not active in this chat.");
    }

    const dm = isDmChannel(channel);
    let rootKeyB64: string;
    let keyIdHex: string | undefined;

    if (dm) {
        const peerId = getDmPeerId(channel);
        const peer = peerId ? getPeer(peerId) : undefined;
        if (!peer) throw new Error("No Hybrid PQ session exists for this DM.");
        rootKeyB64 = peer.dmRootKeyB64;
    } else {
        const rec = getChannelRecord(channel.id);
        if (!rec || !rec.enabled) throw new Error("No active E2EE key for this channel.");
        rootKeyB64 = rec.keyB64;
        keyIdHex = rec.keyId;
    }

    // Encrypt every file locally first (fail-closed before any network request)
    const encryptedFiles: File[] = [];
    for (const file of params.files) {
        const rawBytes = new Uint8Array(await file.arrayBuffer());
        const encryptedBytes = await encryptFileAttachment({
            rootKeyB64,
            scope: dm ? "dm" : "channel",
            keyIdHex,
            channelId: params.channelId,
            authorId: myId,
            filename: file.name,
            mimeType: file.type || "application/octet-stream",
            fileBytes: rawBytes
        });

        const opaqueName = makeOpaqueEncryptedFilename();
        encryptedFiles.push(new File(
            [encryptedBytes],
            opaqueName,
            { type: "application/octet-stream" }
        ));

        // Cache locally by opaque filename so the sender sees it immediately with zero CDN latency
        const previewBlob = new Blob([rawBytes], { type: file.type || "application/octet-stream" });
        selfUploadCache.set(opaqueName, {
            name: file.name || "file",
            mimeType: file.type || "application/octet-stream",
            size: rawBytes.length,
            blobUrl: URL.createObjectURL(previewBlob),
            scope: dm ? "dm" : "channel",
            keyIdHex: keyIdHex ?? "00000000"
        });
    }

    // Encrypt optional caption text
    let encryptedContent = "";
    const text = params.plaintextMessage?.trim();
    if (text) {
        if (isE2eeWireMessage(text)) {
            encryptedContent = text;
        } else if (dm) {
            encryptedContent = await encryptDmMessage(rootKeyB64, params.plaintextMessage!, params.channelId, myId);
        } else {
            encryptedContent = await encryptChannelMessage(rootKeyB64, keyIdHex!, params.plaintextMessage!, params.channelId, myId);
        }
    }

    // Request upload slots from Discord for the opaque .e2ee.bin blobs
    const { body } = await RestAPI.post({
        url: `/channels/${params.channelId}/attachments`,
        body: {
            files: encryptedFiles.map((f, idx) => ({
                filename: f.name,
                file_size: f.size,
                id: String(idx),
                is_clip: false
            }))
        }
    }) as { body: { attachments: Array<{ id: number | string; upload_url: string; upload_filename: string; }>; }; };

    // Upload encrypted binary blobs
    const uploadedAttachments = await Promise.all(
        body.attachments.map(async (slot, idx) => {
            const file = encryptedFiles[idx];
            const putRes = await fetch(slot.upload_url, {
                method: "PUT",
                headers: { "Content-Type": "application/octet-stream" },
                body: file
            });
            if (!putRes.ok) {
                throw new Error(`Attachment upload failed (HTTP ${putRes.status})`);
            }
            return {
                id: String(slot.id),
                uploaded_filename: slot.upload_filename,
                filename: file.name
            };
        })
    );

    // Post the Discord message referencing the encrypted attachments
    await RestAPI.post({
        url: `/channels/${params.channelId}/messages`,
        body: {
            content: encryptedContent,
            attachments: uploadedAttachments,
            ...(params.messageReference ? { message_reference: params.messageReference } : {})
        }
    });

    if (params.clearDraft) {
        UploadManager.clearAll(params.channelId, DraftType.ChannelMessage);
        FluxDispatcher.dispatch({
            type: "DRAFT_CLEAR",
            channelId: params.channelId,
            draftType: DraftType.ChannelMessage
        });
        ComponentDispatch?.dispatchToLastSubscribed?.("CLEAR_TEXT");
    }
}

/**
 * Download and decrypt an `.e2ee.bin` Discord attachment (cached in memory by attachment.id).
 */
export async function decryptAttachmentWithCache(params: {
    attachment: MessageAttachment;
    channelId: string;
    authorId: string;
}): Promise<DecryptedAttachmentView> {
    const cached = decryptedCache.get(params.attachment.id);
    if (cached) return cached;

    if (params.attachment.filename && selfUploadCache.has(params.attachment.filename)) {
        const localView = selfUploadCache.get(params.attachment.filename)!;
        decryptedCache.set(params.attachment.id, localView);
        return localView;
    }

    const url = params.attachment.url || params.attachment.proxy_url;
    if (!url) throw new Error("Attachment URL missing");

    let encryptedBytes: Uint8Array;
    if (Native?.fetchEncryptedAttachment) {
        const nativeRes = await Native.fetchEncryptedAttachment(url);
        encryptedBytes = nativeRes instanceof Uint8Array ? nativeRes : new Uint8Array(nativeRes);
    } else {
        const res = await fetch(url);
        if (!res.ok) throw new Error(`Failed to fetch encrypted attachment (HTTP ${res.status})`);
        encryptedBytes = new Uint8Array(await res.arrayBuffer());
    }

    const header = inspectEncryptedFileHeader(encryptedBytes);
    if (!header) {
        throw new Error("Invalid .e2ee.bin file header");
    }

    const channel = ChannelStore.getChannel(params.channelId);
    const candidateKeys: string[] = [];

    if (header.scope === "dm") {
        const peerId = getDmPeerId(channel);
        if (peerId) candidateKeys.push(...getPeerCandidateRootKeys(peerId));
    } else {
        const keyB64 = resolveChannelKeyById(params.channelId, header.keyIdHex);
        if (keyB64) candidateKeys.push(keyB64);
    }

    if (candidateKeys.length === 0) {
        throw new Error(
            header.scope === "dm"
                ? "Missing Hybrid PQ DM session key for this encrypted file."
                : `Missing channel key (${header.keyIdHex}) for this encrypted file.`
        );
    }

    let lastErr: unknown;
    for (const rootKeyB64 of candidateKeys) {
        try {
            const plain = await decryptFileAttachment({
                rootKeyB64,
                channelId: params.channelId,
                authorId: params.authorId,
                encryptedBytes
            });
            const blob = new Blob([plain.bytes], { type: plain.mimeType });
            const blobUrl = URL.createObjectURL(blob);
            const view: DecryptedAttachmentView = {
                name: plain.name,
                mimeType: plain.mimeType,
                size: plain.bytes.length,
                blobUrl,
                scope: header.scope,
                keyIdHex: header.keyIdHex
            };
            decryptedCache.set(params.attachment.id, view);
            return view;
        } catch (err) {
            lastErr = err;
        }
    }

    throw lastErr ?? new Error("Failed to decrypt attachment.");
}
