import { loadCore } from './core.js';
import { get } from './db.js';

const status = document.getElementById('status');
const open = (page) => chrome.tabs.create({ url: chrome.runtime.getURL(`src/${page}`) });
try {
  await loadCore();
  const device = await get('meta', 'device');
  status.textContent = device ? 'Locked.' : 'Not set up yet.';
  const button = document.createElement('button');
  button.textContent = device ? 'Open rootpass' : 'Set up';
  button.addEventListener('click', () => open(device ? 'vault.html' : 'setup.html'));
  status.after(button);
} catch (e) {
  status.textContent = `The core did not load (${e.message}).`;
}
