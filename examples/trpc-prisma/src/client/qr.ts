// The otpauth:// URI as a QR code for the authenticator app, drawn as one SVG
// path (no canvas, no inline markup, nothing the CSP has to allow). Dark
// modules on a light tile in both themes: scanners read that reliably.
import { encode } from 'uqr';

const SVG = 'http://www.w3.org/2000/svg';

export function qrCode(text: string, label: string): SVGSVGElement {
  const { size, data } = encode(text, { ecc: 'M', border: 4 });
  const path: string[] = [];

  data.forEach((row, y) => {
    row.forEach((dark, x) => {
      if (dark) path.push(`M${x} ${y}h1v1h-1z`);
    });
  });

  const svg = document.createElementNS(SVG, 'svg');

  svg.setAttribute('viewBox', `0 0 ${size} ${size}`);
  svg.setAttribute('class', 'qr');
  svg.setAttribute('role', 'img');
  svg.setAttribute('aria-label', label);
  svg.setAttribute('shape-rendering', 'crispEdges');

  const tile = document.createElementNS(SVG, 'rect');

  tile.setAttribute('width', String(size));
  tile.setAttribute('height', String(size));
  tile.setAttribute('class', 'qr-tile');

  const modules = document.createElementNS(SVG, 'path');

  modules.setAttribute('d', path.join(''));
  modules.setAttribute('class', 'qr-modules');

  svg.append(tile, modules);

  return svg;
}
