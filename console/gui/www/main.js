// Load the console's WebAssembly and start it in a canvas on this page. It
// calls the console's API on this page's origin.
import init, { run } from './wasm/corus_console_gui.js';

const status = document.getElementById('status');
try {
  await init();
  run(window.location.origin);
  status.remove();
} catch (e) {
  status.textContent = `The console could not start: ${e}`;
  console.error(e);
}
