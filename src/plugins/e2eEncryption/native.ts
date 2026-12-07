/*
 * Vencord Plugin: E2EEncryption (v2 — Hybrid Post-Quantum)
 * Electron main-process helper to fetch encrypted .e2ee.bin attachments from Discord CDN without CORS errors.
 */

import { IpcMainInvokeEvent } from "electron";

const ALLOWED_HOSTS = new Set(["cdn.discordapp.com", "media.discordapp.net"]);

export async function fetchEncryptedAttachment(_e: IpcMainInvokeEvent, url: string): Promise<Uint8Array> {
    const parsed = new URL(url);
    if (parsed.protocol !== "https:") {
        throw new Error(`Disallowed protocol: ${parsed.protocol}`);
    }
    if (!ALLOWED_HOSTS.has(parsed.hostname)) {
        throw new Error(`Disallowed host: ${parsed.hostname}`);
    }

    const res = await fetch(url);
    if (!res.ok) {
        throw new Error(`Failed to fetch encrypted attachment (HTTP ${res.status})`);
    }
    return new Uint8Array(await res.arrayBuffer());
}
