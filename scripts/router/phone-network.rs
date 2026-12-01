/// Start a client-only router with a fresh, memory-only I2P Destination.
#[wasm_bindgen]
pub async fn start_phone_network(
    config: String,
    on_event: js_sys::Function,
) -> Result<BrowserNetwork, JsValue> {
    BrowserNetwork::start(ClientIdentity::generate::<BrowserRuntime>(), &config, on_event).await
}
