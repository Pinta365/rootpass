import { loadCore } from './core.js';
import { get } from './db.js';

const status = document.getElementById('status');
try {
  await loadCore();
  const device = await get('meta', 'device');
  status.textContent = device ? 'Locked.' : 'Not set up yet. Setup comes in phase 3 (docs/PLAN.md).';
} catch (e) {
  status.textContent = `The core did not load (${e.message}).`;
}
