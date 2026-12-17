// SPDX-License-Identifier: AGPL-3.0-only
export const palettes = {
  Teal: '#007466',
  Blue: '#1462bf',
  Indigo: '#4f46e5',
  Emerald: '#047857',
  Violet: '#7c3aed',
  Orange: '#bc4d0c',
  Slate: '#475569',
};
export type Mode = 'auto' | 'light' | 'dark' | 'contrast';
export type Density = 'comfortable' | 'standard' | 'compact';
export interface Preferences {
  mode: Mode;
  color: string;
  density: Density;
  collapsed: boolean;
  closed: string[];
}
export function preferences(data: Partial<Preferences> | null): Preferences {
  return {
    mode: data?.mode && ['light', 'dark', 'contrast'].includes(data.mode) ? data.mode : 'auto',
    color: data?.color && /^#[\da-f]{6}$/i.test(data.color) ? data.color : palettes.Teal,
    density:
      data?.density && ['comfortable', 'compact'].includes(data.density) ? data.density : 'standard',
    collapsed: data?.collapsed === true,
    closed: Array.isArray(data?.closed) ? data.closed.filter((k) => typeof k === 'string') : [],
  };
}
function rgb(color: string) {
  return [1, 3, 5].map((i) => parseInt(color.slice(i, i + 2), 16));
}
export function luminance(color: string) {
  return rgb(color).reduce((sum, byte, i) => {
    const n = byte / 255;
    return sum + [0.2126, 0.7152, 0.0722][i] * (n <= 0.04045 ? n / 12.92 : ((n + 0.055) / 1.055) ** 2.4);
  }, 0);
}
export function contrast(a: string, b: string) {
  const x = luminance(a),
    y = luminance(b);
  return (Math.max(x, y) + 0.05) / (Math.min(x, y) + 0.05);
}
export function accessible(color: string, base: string, ratio = 4.5) {
  const channels = rgb(color);
  const end = luminance(base) > 0.3 ? 0 : 255;
  for (let i = 0; i <= 100; i++) {
    const hex =
      '#' +
      channels
        .map((c) =>
          Math.round(c + ((end - c) * i) / 100)
            .toString(16)
            .padStart(2, '0'),
        )
        .join('');
    if (contrast(hex, base) >= ratio) return hex;
  }
  return end ? '#ffffff' : '#000000';
}
