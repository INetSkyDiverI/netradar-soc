"use strict";
// Set di icone a linee, su griglia 24x24. "f" = sagoma piena.
const WIFI_PATH = "M2 9a14 14 0 0 1 20 0M5.5 12.8a9 9 0 0 1 13 0M9 16.3a4 4 0 0 1 6 0M12 20h.1";
const GLOBE_PATH = "M12 3a9 9 0 1 0 .1 0M3 12h18M12 3c-5 5-5 13 0 18M12 3c5 5 5 13 0 18";
const GLYPHS = {
  Windows: { f: true, d: "M3 5.4 10.4 4.4V11.4H3zM11.6 4.2 21 3V11.4H11.6zM3 12.6H10.4V19.6L3 18.6zM11.6 12.6H21V21L11.6 19.8z" },
  "Linux/Unix": { f: true, d: "M12 2C9 2 8 4.5 8 7c0 2-.5 3-1.8 4.8C4.8 13.8 4 15.5 4.5 17c.3.8 1 .5 1.3.2.2 1 .8 2 1.6 2.6L5 21.5c0 .8 3 1 5 .5h4c2 .5 5 .3 5-.5l-2.4-1.7c.8-.6 1.4-1.6 1.6-2.6.3.3 1 .6 1.3-.2.5-1.5-.3-3.2-1.7-5.2C16.5 10 16 9 16 7c0-2.500-1-5-4-5zM12 11c-2 0-3.5 3-3.5 5.5S10 20 12 20s3.500-1 3.500-3.500S14 11 12 11zM9.3 6.5a1 1 0 1 0 2 0 1 1 0 1 0-2 0zM12.7 6.5a1 1 0 1 0 2 0 1 1 0 1 0-2 0z" },
  Apple: { f: true, d: "M12 7.2c1.2 0 2.2-.9 4-.9 1.7 0 3 .8 3.8 2-3.2 1.8-2.7 6.2.6 7.5-.8 2.2-2.6 5.2-4.6 5.2-1.4 0-2-.8-3.8-.8s-2.500.8-3.800.8c-2.5 0-5.2-4.7-5.2-8.6 0-3.5 2.3-6.1 5-6.1 1.8 0 2.8.9 4 .9zM12 6c-.2-2.300 1.700-4.300 3.900-4.500.3 2.300-1.700 4.600-3.9 4.500z" },
  Android: { f: true, d: "M5 11a7 7 0 0 1 14 0zM8.3 8a1 1 0 1 0 2 0 1 1 0 1 0-2 0zM13.7 8a1 1 0 1 0 2 0 1 1 0 1 0-2 0zM5 12.5h14V19a1.5 1.5 0 0 1-1.500 1.500h-11A1.500 1.500 0 0 1 5 19z" },
  Router: { f: true, d: "M3 13h18v7H3zM6 15.500v2h2v-2zM10 15.500v2h2v-2zM6 4h1.800v9H6zM16.200 4H18v9h-1.800z" },
  Switch: { f: true, d: "M2 7.500h20v9H2zM4.500 10.500v3h3v-3zM10.500 10.500v3h3v-3zM16.500 10.500v3h3v-3z" },
  "Web TV": { f: true, d: "M2.500 4h19v13h-19zM10 7.500v6l5.500-3zM8 19h8v1.800H8z" },
  Stampante: { f: true, d: "M7 2.500h10V8H7zM3 9h18v8h-3v-3.500H6V17H3zM7 14.500h10v7H7z" },
  Telecamera: { f: true, d: "M3 4h18v3H3zM5 8h14a7 7 0 0 1-14 0zM9.400 10.800a2.600 2.600 0 1 0 5.200 0 2.600 2.600 0 1 0-5.200 0z" },
  IoT: { f: true, d: "M6 6h12v12H6zM9.500 9.500v5h5v-5zM8.500 2h2v4h-2zM13.500 2h2v4h-2zM8.500 18h2v4h-2zM13.500 18h2v4h-2zM2 8.500h4v2H2zM2 13.500h4v2H2zM18 8.500h4v2h-4zM18 13.500h4v2h-4z" },
  Smartphone: { f: true, d: "M8 2h8a1.500 1.500 0 0 1 1.500 1.500v17A1.500 1.500 0 0 1 16 22H8a1.500 1.500 0 0 1-1.500-1.500v-17A1.500 1.500 0 0 1 8 2zM8.500 4.500v13h7v-13zM11 19v1.500h2V19z" },
  Hotspot: { f: true, d: "M9.500 11.500a2.500 2.500 0 1 0 5 0 2.500 2.500 0 1 0-5 0zM11 15h2l1.500 7h-5zM6.800 17a7.500 7.500 0 1 1 10.400 0l-1.400-1.500a5.500 5.500 0 1 0-7.600 0z" },
  "Rete Wi-Fi aperta": { f: true, d: "M12 21 2 9.500a15.500 15.500 0 0 1 20 0z" },
  "Sorgente esterna": { d: GLOBE_PATH },
  Teschio: { f: true, d: "M12 2a8.500 8.500 0 0 0-5 15.400V22h10v-4.600A8.500 8.500 0 0 0 12 2zM6.800 10.500a1.900 1.900 0 1 0 3.800 0 1.900 1.900 0 1 0-3.800 0zM13.400 10.500a1.900 1.900 0 1 0 3.800 0 1.900 1.900 0 1 0-3.800 0zM12 13.500l-1.300 2.500h2.600z" },
  Sconosciuto: { d: "M9 9a3 3 0 1 1 4.200 2.700c-.8.4-1.200 1-1.200 2v.800M12 18h.1" },

  radar: { d: "M12 3a9 9 0 1 0 9 9M12 7a5 5 0 1 0 5 5M12 12l7-7M12 12h.1" },
  pcs: { d: "M3 4h13v10H3zM7 18h5M9.5 14v4M18 8h3v12h-5v-3M18.5 17h.1" },
  map: { d: GLOBE_PATH },
  dashboard: { d: "M3 3h8v10H3zM13 3h8v6h-8zM13 11h8v10h-8zM3 15h8v6H3z" },
  events: { d: "M12 3 22 20H2zM12 10v4M12 17h.1" },
  devices: { d: "M3 12h4l3-8 4 16 3-8h4" },
  problems: { d: "M14.5 5.5a5 5 0 0 0-6.3 6.3L3 17l4 4 5.2-5.2a5 5 0 0 0 6.3-6.3L15 13l-4-4z" },
  wifi: { d: WIFI_PATH },
  wifiFree: { d: "M5.5 11V8a5 5 0 0 1 9.5-2.2M5 11h14v10H5zM12 15v3" },
  settings: { d: "M4 6h10M18 6h2M4 12h2M10 12h10M4 18h12M20 18h.1M16 4v4M8 10v4M18 16v4" },
  about: { d: "M12 3a9 9 0 1 0 .1 0M12 11v6M12 7.5h.1" },
  sound: { d: "M4 9h4l5-4v14l-5-4H4zM16.5 9a4.5 4.5 0 0 1 0 6M19 6.5a8 8 0 0 1 0 11" },
  soundOff: { d: "M4 9h4l5-4v14l-5-4H4zM16.5 9.5l5 5M21.5 9.5l-5 5" },
  fullscreen: { d: "M4 9V4h5M15 4h5v5M20 15v5h-5M9 20H4v-5" },
  power: { d: "M12 3v9M7 6.5a8 8 0 1 0 10 0" },
};

function iconSvg(name) {
  const glyph = GLYPHS[name] || GLYPHS.Sconosciuto;
  return `<svg class="ico${glyph.f ? " full" : ""}" viewBox="0 0 24 24" aria-hidden="true"><path d="${glyph.d}"/></svg>`;
}
for (const holder of document.querySelectorAll("[data-icon]")) holder.innerHTML = iconSvg(holder.dataset.icon);
