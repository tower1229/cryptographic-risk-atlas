export function ratio(numerator, denominator) {
  const fraction = denominator === 0 ? null : numerator / denominator;
  return { numerator, denominator, fraction, percentage: fraction === null ? null : Math.round(1000 * fraction) / 10 };
}
