// Clearing the clipboard ([CLI-4]). The vault page writes a copied secret; the keeper (an offscreen document) clears it
// after CLIPBOARD_MS. A page without focus cannot write the clipboard (`navigator.clipboard` rejects), and a closed
// page has no timer, so the clearing is left to the keeper, which needs neither.

/** A copied secret is cleared after this long ([CLI-4]). */
export const CLIPBOARD_MS = 30_000;

/** Replaces the clipboard's contents with empty text. Works without focus in an offscreen document. */
export function clearClipboard() {
  const empty = (e) => {
    e.clipboardData.setData('text/plain', '');
    e.preventDefault();
  };
  document.addEventListener('copy', empty);
  try {
    return document.execCommand('copy');
  } finally {
    document.removeEventListener('copy', empty);
  }
}
