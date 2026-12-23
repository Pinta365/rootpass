// What differs between the browsers: one place, so that the pages stay the same in Chrome, Edge and Firefox.

/** Whether this runs as the Firefox extension. */
export const FIREFOX = globalThis.location?.protocol === 'moz-extension:';

/**
 * The relying party of the device passkey in Firefox ([DEV-7]). Firefox lets an extension use only a domain it has host
 * permission for, not its own origin (bug 1693562). This name is rootpass's own and has no DNS record, so no web page
 * can be served from it and ask for the passkey. It never changes: the passkeys are bound to it.
 */
export const PASSKEY_HOST = 'passkey.rootpass.56k.guru';

const HOST = { origins: [`https://${PASSKEY_HOST}/*`] };

/**
 * What the extension sends, in the words of Firefox's data consent ([CLI-16]). `sync` is what a store can hold, although
 * it leaves the device encrypted; `signin` is a rootcard sign-in; `breach` the hash prefixes of passwords ([BRE-1]).
 */
export const SENDS = {
  sync: ['authenticationInfo', 'personallyIdentifyingInfo', 'financialAndPaymentInfo'],
  signin: ['authenticationInfo'],
  breach: ['authenticationInfo'],
};

/** The message when Firefox does not let the extension send. */
export const NO_CONSENT = 'Firefox does not allow Rootpass to send this data, so nothing was sent. Try again and choose Allow, or turn it on under Add-ons, Rootpass, Permissions and data.';

const denied = () => Object.assign(new Error(NO_CONSENT), { code: 'no_consent' });

/**
 * Ask the user in Firefox for what the next step needs: the passkey's host and the data it sends (`kinds` of [`SENDS`]).
 * Call it first in a click or submit handler, before any `await`: Firefox asks only during the user's action. It shows
 * nothing when all of it is granted already. The checks that count are [`checkConsent`] and [`checkPasskeyHost`].
 */
export async function askFirefox({ passkey = false, kinds = [] } = {}) {
  if (!FIREFOX) return;
  const data_collection = [...new Set(kinds.flatMap((k) => SENDS[k]))];
  const want = { ...(passkey ? HOST : {}), ...(data_collection.length > 0 ? { data_collection } : {}) };
  if (Object.keys(want).length === 0) return;
  await chrome.permissions.request(want).catch(() => {});
}

/** Throws `no_consent` unless Firefox's data consent covers `kind`; every request that leaves the device asks first. */
export async function checkConsent(kind) {
  if (FIREFOX && !(await chrome.permissions.contains({ data_collection: SENDS[kind] }))) throw denied();
}

/** Throws `passkey_host` when the user has taken back the host permission that the passkey needs. */
export async function checkPasskeyHost() {
  if (FIREFOX && !(await chrome.permissions.contains(HOST))) throw new Error('passkey_host');
}

/**
 * Whether this page runs in a private window of Firefox (when the user allows that). Such a page has no IndexedDB of the
 * extension's: it asks the background, and opens rootpass's own pages in a normal window.
 */
export const isPrivate = () => FIREFOX && chrome.extension.inIncognitoContext;

/** A name for this browser in the device list, such as "Chrome on Windows", or undefined where it does not tell. */
export async function browserLabel() {
  if (FIREFOX) {
    const { os } = await chrome.runtime.getPlatformInfo();
    const name = { win: 'Windows', mac: 'macOS', linux: 'Linux', openbsd: 'OpenBSD' }[os];
    return `Firefox${name ? ` on ${name}` : ''}`;
  }
  const ua = navigator.userAgentData;
  const brand = ua?.brands?.map((b) => b.brand).find((b) => /^(Google Chrome|Microsoft Edge|Chromium|Brave|Opera)$/.test(b));
  return brand && `${brand.replace(/^(Google|Microsoft) /, '')}${ua.platform ? ` on ${ua.platform}` : ''}`;
}
