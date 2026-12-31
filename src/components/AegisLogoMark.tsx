import React from 'react';

interface AegisLogoMarkProps {
  className?: string;
}

/**
 * AegisOps abstract geometric folded-ribbon "A" prism mark (no shield cliché).
 */
export const AegisLogoMark: React.FC<AegisLogoMarkProps> = ({ className = 'w-8 h-8' }) => (
  <svg
    xmlns="http://www.w3.org/2000/svg"
    viewBox="0 0 64 64"
    fill="none"
    className={className}
    aria-hidden="true"
  >
    <defs>
      <linearGradient id="aegis-mark-left" x1="10" y1="54" x2="36" y2="8" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#1A47B8" />
        <stop offset="55%" stopColor="#2563EB" />
        <stop offset="100%" stopColor="#38BDF8" />
      </linearGradient>
      <linearGradient id="aegis-mark-right" x1="32" y1="8" x2="54" y2="54" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#1E3A8A" />
        <stop offset="100%" stopColor="#131F42" />
      </linearGradient>
      <linearGradient id="aegis-mark-bar" x1="16" y1="48" x2="46" y2="34" gradientUnits="userSpaceOnUse">
        <stop offset="0%" stopColor="#1D4ED8" />
        <stop offset="100%" stopColor="#38BDF8" />
      </linearGradient>
    </defs>
    {/* Right midnight navy architectural blade */}
    <polygon points="34,10 54,54 44.5,54 29.5,21" fill="url(#aegis-mark-right)" />
    {/* Bottom-right fold shadow */}
    <polygon points="31.5,41.5 44.5,54 54,54 37.5,38.5" fill="#0F172A" opacity="0.88" />
    {/* Interlocking cross ribbon */}
    <polygon points="18.5,44.5 41.5,34.5 44.5,41 19.5,54" fill="url(#aegis-mark-bar)" />
    {/* Left royal cobalt blade */}
    <polygon points="28,10 34,10 19.5,54 10,54" fill="url(#aegis-mark-left)" />
    {/* Luminous sky-cyan edge */}
    <path d="M33.5 11.5L43.5 34" stroke="#38BDF8" strokeWidth="1.2" strokeLinecap="round" opacity="0.9" />
    {/* Floating core diamond node */}
    <polygon points="32,27.5 36.2,31.7 32,35.9 27.8,31.7" fill="#38BDF8" />
  </svg>
);
