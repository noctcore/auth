// The browser client: plain TypeScript and Vite, no UI library. Fonts are
// bundled, so the page loads nothing from another origin (the CSP allows only
// its own).
import '@fontsource-variable/manrope';
import '@fontsource/dm-mono/400.css';
import './styles.css';
import { startApp } from './app';

const root = document.getElementById('app');

if (root !== null) startApp(root);
