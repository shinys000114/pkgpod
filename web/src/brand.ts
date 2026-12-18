// SPDX-License-Identifier: AGPL-3.0-only
import { reactive } from 'vue';
import type { Mode, Density } from './theme';
export interface Brand {
  revision: number;
  name: string;
  description: string;
  environment: string;
  login_message: string;
  footer: string;
  mode: Mode;
  color: string;
  density: Density;
  show_name: boolean;
  logo: string;
  dark_logo: string;
  favicon: string;
}
export const defaults: Brand = {
  revision: 0,
  name: 'pkgpod',
  description: '',
  environment: '',
  login_message: '',
  footer: '',
  mode: 'auto',
  color: '#007466',
  density: 'standard',
  show_name: true,
  logo: '',
  dark_logo: '',
  favicon: '',
};
export const current: Brand = reactive({
  ...defaults,
  ...(JSON.parse(document.querySelector<HTMLMetaElement>('meta[name=instance]')?.content || 'null') ||
    {}),
});
export const image = (data: string) => 'data:image/png;base64,' + data;

export function applyBrand(next: Brand) {
  if (next.revision < current.revision) return;
  const suffix = ' · ' + current.name;
  if (document.title.endsWith(suffix)) {
    document.title = document.title.slice(0, -suffix.length) + ' · ' + next.name;
  }
  Object.assign(current, next);
  const metadata = document.querySelector<HTMLMetaElement>('meta[name=instance]');
  if (metadata) metadata.content = JSON.stringify(next);
  let icon = document.head.querySelector<HTMLLinkElement>('link[rel=icon]');
  if (!next.favicon) {
    icon?.remove();
    return;
  }
  if (!icon) {
    icon = document.createElement('link');
    icon.rel = 'icon';
    icon.type = 'image/png';
    document.head.append(icon);
  }
  icon.href = image(next.favicon);
}
