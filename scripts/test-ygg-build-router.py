#!/usr/bin/env python3
"""Build a disposable test-observer router; never use its output in production."""
import argparse
from pathlib import Path
import runpy
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[1]
PRODUCTION = runpy.run_path(str(ROOT / 'scripts/build_browser_router.py'))


def replace_once(path, old, new):
    text = path.read_text()
    if text.count(old) != 1:
        raise RuntimeError(f'unexpected observer insertion point: {path.name}')
    path.write_text(text.replace(old, new, 1))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--source', default=PRODUCTION['REPOSITORY'], help='upstream repo or local mirror')
    parser.add_argument('--out', type=Path, default=ROOT / 'target/ygg-router-test-pkg')
    args = parser.parse_args()
    output = args.out.resolve()
    if output == (ROOT / 'target/browser-router-pkg').resolve():
        raise RuntimeError('test observer must not overwrite the production package')
    with tempfile.TemporaryDirectory(prefix='i2phone-ygg-observer-') as temp:
        repo = Path(temp) / 'repo'
        subprocess.run(['git', 'clone', '--no-checkout', args.source, str(repo)], check=True)
        subprocess.run(['git', '-C', str(repo), 'checkout', '--detach', PRODUCTION['REVISION']], check=True)
        router = repo / 'browser-router'
        subprocess.run(['python3', 'scripts/prepare_emissary.py'], cwd=router, check=True)
        for patch in ('one-hop.patch', 'idle-streams.patch', 'raw-backpressure.patch'):
            subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', str(ROOT / 'scripts/router' / patch)], cwd=router, check=True)
        with (router / 'src/network.rs').open('a') as network:
            network.write('\n' + (ROOT / 'scripts/router/phone-network.rs').read_text())
        for patch in ('ygg-transport.patch', 'phone-pool.patch', 'phone-routing.patch'):
            subprocess.run(['patch', '--batch', '--fuzz=0', '-p1', '-i', str(ROOT / 'scripts/router' / patch)], cwd=router, check=True)

        network = router / 'src/network.rs'
        old = '            let ntcp2_baseline = crate::metrics::metrics_snapshot().counter("ntcp2_handshake_success_count");'
        observer = '''            // TEST ONLY: deliver this router's actual signed RI to the test harness.
            if ygg {
                let callback = js_sys::Reflect::get(&js_sys::global(), &"testYggLocalRouterInfo".into()).map_err(|_| "test callback lookup failed")?;
                let callback: js_sys::Function = callback.dyn_into().map_err(|_| "test callback missing")?;
                callback.call1(&JsValue::UNDEFINED, &js_sys::Uint8Array::from(local_info.as_slice())).map_err(|_| "test callback failed")?;
            }
'''
        replace_once(network, old, observer + old)
        old = '            let live = bootstrap::live_netdb(&snapshot.routers);'
        explicit_target = '''            // TEST ONLY: explicitly dial a verified snapshot entry when requested.
            let test_target = if ygg && js_sys::Reflect::get(&js_sys::global(), &"testYggExplicitDial".into()).ok().and_then(|v| v.as_bool()).unwrap_or(false) {
                Some(emissary_core::primitives::RouterInfo::parse::<BrowserRuntime>(&snapshot.routers[0]).map_err(|_| "bad test peer")?)
            } else { None };
'''
        replace_once(network, old, explicit_target + old)
        replace_once(network, '            let (router, _events, local_info) =',
                     '            let (mut router, _events, local_info) =')
        old = '            let client_handle = router.client_handle();'
        replace_once(network, old, '            if let Some(info) = test_target { router.test_dial_router(info); }\n' + old)
        transport = router / 'upstream/emissary/emissary-core/src/transport/mod.rs'
        old = 'impl<R: Runtime> TransportManager<R> {'
        new = old + '\n    pub fn test_dial_router(&mut self, info: crate::primitives::RouterInfo) { let id = info.identity.id(); self.router_ctx.profile_storage().test_add_direct_router(info); self.on_dial_router(id, Vec::new()); }'
        replace_once(transport, old, new)
        router_impl = router / 'upstream/emissary/emissary-core/src/router/mod.rs'
        old = 'impl<R: Runtime> Router<R> {'
        new = old + '\n    pub fn test_dial_router(&mut self, info: crate::primitives::RouterInfo) { self.transport_manager.test_dial_router(info); }'
        replace_once(router_impl, old, new)
        profile = router / 'upstream/emissary/emissary-core/src/profile.rs'
        old = '    pub fn add_router(&self, router_info: RouterInfo) -> bool {'
        new = '''    // TEST ONLY: make one verified RI available for a direct transport dial
    // without placing its non-transit identity in any tunnel-selection bucket.
    pub fn test_add_direct_router(&self, info: RouterInfo) {
        let id = info.identity.id();
        self.routers.write().insert(id.clone(), info);
        self.profiles.write().entry(id).or_insert_with(Profile::new_with_activity::<R>);
    }

''' + old
        replace_once(profile, old, new)
        metrics = router / 'src/metrics.rs'
        with metrics.open('a') as file:
            file.write('''
// TEST ONLY: observe authenticated transport activity without changing production ABI.
#[wasm_bindgen::prelude::wasm_bindgen]
pub fn test_ygg_metrics() -> String {
    let snapshot = metrics_snapshot();
    serde_json::json!({
        "inbound": snapshot.counter("ntcp2_inbound_count"),
        "handshake": snapshot.counter("ntcp2_handshake_success_count"),
        "blocks": snapshot.observations.get("ntcp2_blocks_per_msg").copied().unwrap_or(0),
        "i2np": snapshot.counter("test_ygg_authenticated_i2np")
    }).to_string()
}
''')
        active = router / 'upstream/emissary/emissary-core/src/transport/ntcp2/session/active.rs'
        old = '                                        } else {\n                                            Some(message)\n                                        },'
        new = '                                        } else {\n                                            R::client_event("test_ygg_authenticated_i2np", 1);\n                                            Some(message)\n                                        },'
        replace_once(active, old, new)
        output.mkdir(parents=True, exist_ok=True)
        subprocess.run(['wasm-pack', 'build', '--target', 'web', '--release', '--out-name', 'i2phone_router', '--out-dir', str(output), '--locked'], cwd=router, check=True)
        print(f'Test-only observer package: {output}')


if __name__ == '__main__':
    main()
