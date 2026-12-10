// @ts-check
// Count wording shared by every screen: exactly one takes the singular noun.

/**
 * The noun that goes with a count.
 * @param {number} value
 * @param {string} singular
 * @param {string} [pluralForm] - irregular plural; defaults to `${singular}s`.
 */
export function pluralNoun(value, singular, pluralForm = `${singular}s`) {
  return value === 1 ? singular : pluralForm;
}

/**
 * A count with its noun: "1 packet", "2 packets", "1,234 packets".
 * @param {number} value
 * @param {string} singular
 * @param {string} [pluralForm] - irregular plural; defaults to `${singular}s`.
 */
export function plural(value, singular, pluralForm) {
  return `${value.toLocaleString()} ${pluralNoun(value, singular, pluralForm)}`;
}
