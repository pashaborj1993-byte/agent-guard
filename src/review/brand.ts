/** Agentward brand assets used in reports. See docs/brand and TRADEMARKS.md. */
export const PRODUCT_NAME = 'Agentward Scan';

export const BRAND = {
  indigo: '#4338CA',
  teal: '#0D9488',
  mint: '#5EEAD4',
  ink: '#0F172A',
};

/** The shield mark, inline SVG (64x64 viewBox). */
export function markSvg(size = 40, id = 'aw-g'): string {
  return `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64" width="${size}" height="${size}" role="img" aria-label="Agentward"><defs><linearGradient id="${id}" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="${BRAND.indigo}"/><stop offset="1" stop-color="${BRAND.teal}"/></linearGradient></defs><path d="M32 3.5 L56.5 11.5 V30 C56.5 45.5 46 56 32 60.5 C18 56 7.5 45.5 7.5 30 V11.5 Z" fill="url(#${id})"/><path d="M18.5 45 L32 17 L45.5 45" fill="none" stroke="#fff" stroke-width="5.5" stroke-linecap="round" stroke-linejoin="round"/><circle cx="32" cy="36.5" r="4" fill="${BRAND.mint}"/></svg>`;
}
