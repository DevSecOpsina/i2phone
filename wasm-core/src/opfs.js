// FileSystemWritableFileStream publishes its staged replacement on close.
// Web Locks serialize the compare-and-write across tabs and workers.
const names = ["i2phone-profile-a.bin", "i2phone-profile-b.bin"];
const lock = "i2phone/profile-slots/v1";

async function read(root, name) {
    let file;
    try {
        file = await (await root.getFileHandle(name)).getFile();
    } catch (error) {
        if (error.name === "NotFoundError") return new Uint8Array();
        throw error;
    }
    if (file.size > 1024 * 1024) throw new Error("Vault slot exceeds size limit");
    // An existing zero-length file is a torn slot. An absent file is empty.
    if (file.size === 0) return Uint8Array.of(0);
    return new Uint8Array(await file.arrayBuffer());
}

async function fingerprint(bytes) {
    const digest = new Uint8Array(await crypto.subtle.digest("SHA-256", bytes));
    return Array.from(digest, byte => byte.toString(16).padStart(2, "0")).join("");
}

export function readSlots(root) {
    return navigator.locks.request(lock, {mode: "shared"}, () =>
        Promise.all(names.map(name => read(root, name))));
}

export function writeSlot(root, target, expected, bytes) {
    return navigator.locks.request(lock, async () => {
        const slots = await Promise.all(names.map(name => read(root, name)));
        const disk = await Promise.all(slots.map(fingerprint));
        const base = expected.split(",");
        // An interrupted acknowledgement can be retried without a new write.
        if (disk[1-target] === base[1-target] && disk[target] === await fingerprint(bytes)) return;
        if (disk.join(",") !== expected) throw new Error("Vault changed in another session");
        const handle = await root.getFileHandle(names[target], {create: true});
        const output = await handle.createWritable();
        try {
            await output.write(bytes);
            await output.close();
        } catch (error) {
            await output.abort().catch(() => {});
            throw error;
        }
    });
}
