// SPDX-License-Identifier: AGPL-3.0-only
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
export const current: Brand =
  JSON.parse(document.querySelector<HTMLMetaElement>('meta[name=instance]')?.content || 'null') ||
  defaults;
export const image = (data: string) => 'data:image/png;base64,' + data;
