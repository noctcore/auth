import { encode } from 'uqr';

/**
 * The otpauth:// URI as a QR code for the authenticator app, drawn as one
 * SVG path: no canvas, no script, nothing the CSP has to allow. Dark modules
 * on a light tile in both themes, which scanners read reliably.
 */
export function QrCode({ text, label }: { readonly text: string; readonly label: string }) {
  const { size, data } = encode(text, { ecc: 'M', border: 4 });
  const path: string[] = [];

  data.forEach((row, y) => {
    row.forEach((dark, x) => {
      if (dark) path.push(`M${x} ${y}h1v1h-1z`);
    });
  });

  return (
    <svg
      className="qr"
      viewBox={`0 0 ${size} ${size}`}
      role="img"
      aria-label={label}
      shapeRendering="crispEdges"
    >
      <rect className="qr-tile" width={size} height={size} />
      <path className="qr-modules" d={path.join('')} />
    </svg>
  );
}
