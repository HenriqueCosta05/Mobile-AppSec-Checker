import { exists } from './files';
import type { Context } from '../types';

export const DYNAMIC_CONFIGS = ['app.config.js', 'app.config.ts', 'app.config.mjs', 'app.config.cjs'];
export const STATIC_CONFIGS = ['app.json', 'app.config.json'];

export const isExpo = ({ root, pkg }: Context): boolean =>
  Boolean(pkg.dependencies?.expo) || DYNAMIC_CONFIGS.some((file) => exists(root, file));
