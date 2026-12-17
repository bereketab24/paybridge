import qrcode from "qrcode-generator";

/**
 * Renders a value as a QR code in plain SVG, drawn by React: no HTML injection, no image request, and
 * nothing the Content-Security-Policy has to allow. Used for the otpauth:// enrolment URI, so the
 * secret never leaves the browser.
 */
export function QrCode({ value, size = 200 }: { value: string; size?: number }) {
  const code = qrcode(0, "M");
  code.addData(value);
  code.make();
  const count = code.getModuleCount();
  const margin = 4;
  let path = "";
  for (let row = 0; row < count; row++) {
    for (let col = 0; col < count; col++) {
      if (code.isDark(row, col)) {
        path += `M${col + margin} ${row + margin}h1v1h-1z`;
      }
    }
  }
  const extent = count + margin * 2;
  return (
    <svg className="qr" width={size} height={size} viewBox={`0 0 ${extent} ${extent}`} role="img"
         aria-label="QR code for your authenticator app" shapeRendering="crispEdges">
      <rect width={extent} height={extent} fill="#fff" />
      <path d={path} fill="#000" />
    </svg>
  );
}
