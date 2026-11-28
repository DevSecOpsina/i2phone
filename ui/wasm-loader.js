// Optional WebAssembly router loader. When the Rust package is not present,
// the deterministic JavaScript shim keeps the UI and headless tests usable.

const SHIM_PATH = './wasm-pkg/i2phone_shim.js';
const WASM_PATHS = ['./wasm-pkg/i2phone_wasm.js'];

export async function loadWasmRouter() {
  for (const path of WASM_PATHS) {
    try {
      const module = await import(/* @vite-ignore */ path);
      const initialize = module.default ?? module.init;
      if (typeof initialize !== 'function') throw new Error('WASM module has no initializer');
      // wasm-pack resolves its own .wasm file relative to the generated module.
      const instance = await initialize();
      return { mode: 'wasm', instance, module };
    } catch {
      // Fall back to pure JavaScript.
    }
  }
  const shim = await import(/* @vite-ignore */ SHIM_PATH);
  return { mode: 'fallback', instance: shim, module: shim };
}
