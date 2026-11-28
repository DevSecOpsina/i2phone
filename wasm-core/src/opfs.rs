//! Compare both on-disk slot fingerprints under a Web Lock. Two workers
//! opening the same profile cannot silently overwrite one another's updates.
use crate::VaultSession;
use js_sys::{Array, Uint8Array};
use sha2::{Digest, Sha256};
use wasm_bindgen::{JsCast, prelude::*};
use wasm_bindgen_futures::JsFuture;
use web_sys::{FileSystemDirectoryHandle, WorkerGlobalScope};

#[wasm_bindgen(module = "/src/opfs.js")]
extern "C" {
    #[wasm_bindgen(catch, js_name = readSlots)]
    async fn read_slots(root: &FileSystemDirectoryHandle) -> Result<Array, JsValue>;
    #[wasm_bindgen(catch, js_name = writeSlot)]
    async fn write_slot(
        root: &FileSystemDirectoryHandle,
        target: u8,
        fingerprints: String,
        bytes: Uint8Array,
    ) -> Result<(), JsValue>;
}

async fn root() -> Result<FileSystemDirectoryHandle, JsValue> {
    let storage = if let Some(window) = web_sys::window() {
        window.navigator().storage()
    } else {
        js_sys::global()
            .dyn_into::<WorkerGlobalScope>()?
            .navigator()
            .storage()
    };
    JsFuture::from(storage.get_directory()).await?.dyn_into()
}

pub(super) struct DiskState {
    fingerprints: [String; 2],
    target: usize,
}

impl DiskState {
    pub fn new(slots: [&[u8]; 2], target: usize) -> Self {
        Self {
            fingerprints: slots.map(|s| hex::encode(Sha256::digest(s))),
            target,
        }
    }
}

#[wasm_bindgen]
impl VaultSession {
    /// Open the newest complete OPFS slot. A torn-slot recovery is surfaced
    /// by profile_json(). Call from a secure-context browser worker.
    pub async fn open_opfs(password: String) -> Result<VaultSession, JsValue> {
        let password = zeroize::Zeroizing::new(password);
        let slots = read_slots(&root().await?).await?;
        let a = slots.get(0).dyn_into::<Uint8Array>()?.to_vec();
        let b = slots.get(1).dyn_into::<Uint8Array>()?.to_vec();
        Self::unlock_profile(&password, &a, &b)
    }

    /// Await completion before acknowledging a profile change. A conflict
    /// requires re-opening the profile and reapplying the change.
    pub async fn persist_opfs(&mut self) -> Result<(), JsValue> {
        let target = self.disk.target;
        let digest = hex::encode(Sha256::digest(&self.inner.slot));
        if self.disk.fingerprints[1 - target] == digest {
            return Ok(());
        }
        let expected = self.disk.fingerprints.join(",");
        write_slot(
            &root().await?,
            target as u8,
            expected,
            Uint8Array::from(self.inner.slot.as_slice()),
        )
        .await?;
        self.disk.fingerprints[target] = digest;
        self.disk.target = 1 - target;
        Ok(())
    }
}
