// @ts-check
// Count wording shared by every screen: exactly one takes the singular noun.
// The helpers choose the noun only. Each screen keeps formatting its count the
// way it always has: raw digits ("1234 packets") or locale-grouped digits
// ("1,234 packets"). Use pluralNoun beside the caller's own count expression;
// use groupedPlural only where the screen already showed `count.toLocaleString()`.

/**
 * The noun that goes with a count.
 * @param {unknown} value - the count: a number, or a numeric string from the API.
 * @param {string} singular
 * @param {string} [pluralForm] - irregular plural; defaults to `${singular}s`.
 */
export function pluralNoun(value, singular, pluralForm = `${singular}s`) {
  return Number(value) === 1 ? singular : pluralForm;
}

/**
 * A count in the locale's grouped digits, then its noun: "1 packet", "1,234 packets".
 * Only for screens that already grouped this count with `toLocaleString()`.
 * @param {number} value
 * @param {string} singular
 * @param {string} [pluralForm] - irregular plural; defaults to `${singular}s`.
 */
export function groupedPlural(value, singular, pluralForm) {
  return `${value.toLocaleString()} ${pluralNoun(value, singular, pluralForm)}`;
}
