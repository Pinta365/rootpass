// Service worker. It holds no secrets: unlocked stores live only in the extension page that opened them, and lock when
// it closes ([CLI-3]). Later phases add autofill messaging here ([CLI-5]).
chrome.runtime.onInstalled.addListener(() => {});
