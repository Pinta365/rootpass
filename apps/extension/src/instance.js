// When an unlock needs the rootcard password although R is cached ([RC-6], [UNL-3]). Pure; tested in
// test/instance.test.mjs.

/** Days between rootcard password entries in everyday mode ([UNL-3]); a provisional default (SPEC §17 question 2). */
export const REENTRY_DAYS = 30;

/**
 * Why the rootcard password is needed, or undefined. `confirmed` is what this device last confirmed with the password
 * (`{ instance, at }`); `relation` how the freshly fetched log relates to the stored one ('same', 'newer', 'older',
 * 'fork', or undefined when offline); `instance` the fetched log's current instance hash.
 */
export function passwordReason({ confirmed, relation, instance, now, days = REENTRY_DAYS }) {
  if (!confirmed?.instance) return 'unconfirmed';
  if (relation === 'fork') return 'fork';
  if ((relation === 'newer' || relation === 'same') && instance !== confirmed.instance) return 'instance';
  if (now - confirmed.at > days * 86400) return 'interval';
  return undefined;
}

/** The message that asks for the password, by reason. */
export const REASONS = {
  unconfirmed: 'Enter your rootcard password once to confirm this device.',
  fork: 'Your rootcard identity has two different histories. Enter your rootcard password, and check your identity at its home.',
  instance: 'Your rootcard identity has a new instance (a new home, a restore or a fresh start). Enter your rootcard password to confirm it.',
  interval: `Enter your rootcard password (asked every ${REENTRY_DAYS} days).`,
};
