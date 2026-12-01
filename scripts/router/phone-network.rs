/// Start a client-only router with a fresh, memory-only I2P Destination.
#[wasm_bindgen]
pub async fn start_phone_network(
    config: String,
    on_event: js_sys::Function,
    cancel: Option<js_sys::Promise>,
) -> Result<BrowserNetwork, JsValue> {
    let startup = BrowserNetwork::start(ClientIdentity::generate::<BrowserRuntime>(), &config, on_event);
    match cancel {
        None => startup.await,
        Some(cancel) => {
            let startup = Box::pin(startup);
            let cancelled = Box::pin(wasm_bindgen_futures::JsFuture::from(cancel));
            match futures::future::select(startup, cancelled).await {
                futures::future::Either::Left((result, _)) => result,
                // A resolution or rejection both mean the caller ended the
                // session. Dropping startup drops its TaskScope and children.
                futures::future::Either::Right(_) => Err(JsValue::from_str("phone network startup cancelled")),
            }
        }
    }
}

#[cfg(all(test, target_arch = "wasm32"))]
mod phone_network_tests {
    use super::*;
    use wasm_bindgen_test::*;

    #[wasm_bindgen_test]
    async fn cancellation_releases_the_router_scope() {
        let config = format!(r#"{{"snapshot_url":"https://seeds.example/snapshot.tar.gz","snapshot_sha256":"{}","transport":"raw"}}"#, "a".repeat(64));
        let cancel = js_sys::Promise::resolve(&JsValue::UNDEFINED);
        let result = start_phone_network(config, js_sys::Function::new_no_args(""), Some(cancel)).await;
        assert_eq!(result.err().and_then(|value| value.as_string()).as_deref(), Some("phone network startup cancelled"));
        assert!(TaskScope::enter().is_ok());
    }
}
