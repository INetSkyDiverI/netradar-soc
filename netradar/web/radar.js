"use strict";
// Radar su canvas: il quadrante e' fisso, i sistemi rilevati si trascinano col mouse.
// Le animazioni di allarme nascono solo da eventi realmente rilevati.
const SEVERITY_COLOR = { NORMAL: "#2ee6a0", INFORMATION: "#7dd3fc", LOW: "#facc15", MEDIUM: "#fb923c", HIGH: "#f8626f", CRITICAL: "#ff1f3d" };
const SEVERITY_ICON = { NORMAL: "●", INFORMATION: "ℹ", LOW: "▲", MEDIUM: "◆", HIGH: "✖", CRITICAL: "☢" };
const SEVERITY_ORDER = Object.keys(SEVERITY_COLOR);
const TYPE_COLOR = { Router: "#22d3ee", Switch: "#2dd4bf", Hotspot: "#f472b6", Windows: "#3b9cff", "Linux/Unix": "#ffab1f",
  Android: "#8ee53f", Apple: "#e6ecf5", "Web TV": "#c084fc", Stampante: "#f9a8d4", Telecamera: "#ff8a5c", IoT: "#fde047",
  Smartphone: "#6ee7b7", Sconosciuto: "#8aa0b5", "Rete Wi-Fi aperta": "#4ade80", "Sorgente esterna": "#a78bfa" };
const ATTACK_TAG = { nmap: "SCANNER", ssh: "ATTACCO SSH", dos: "ATTACCO DoS", anomaly: "ANOMALIA" };
const SWEEP_SECONDS = 4, TOKEN = 20, SPRITE = 96, ALARM_SECONDS = 300, INTRUSION_MS = 5000;
const DARK = "#07111f";

function box(c, x, y, w, h, r) { c.beginPath(); c.roundRect(x, y, w, h, r); }
function dot(c, x, y, r, color) { if (color) c.fillStyle = color; c.beginPath(); c.arc(x, y, r, 0, Math.PI * 2); c.fill(); }
function oval(c, x, y, rx, ry, color, tilt = 0) { c.fillStyle = color; c.beginPath(); c.ellipse(x, y, rx, ry, tilt, 0, Math.PI * 2); c.fill(); }
function line(c, ...points) { c.beginPath(); c.moveTo(points[0], points[1]); for (let i = 2; i < points.length; i += 2) c.lineTo(points[i], points[i + 1]); c.stroke(); }

class Radar {
  constructor(canvas, { onSelect, onHover, onSweep, onMove }) {
    this.canvas = canvas;
    this.ctx = canvas.getContext("2d");
    this.onSelect = onSelect; this.onHover = onHover; this.onSweep = onSweep; this.onMove = onMove;
    this.contacts = new Map();
    this.pinned = {};               // id -> [x, y] in unita' di raggio, scelti dall'utente
    this.links = []; this.waves = []; this.acquisitions = []; this.intrusions = [];
    this.sprites = new Map();
    this.zoom = 1; this.selected = ""; this.low = false; this.active = true; this.sweeping = true;
    this.selfAlarm = ""; this.drag = null;
    this.angle = 0; this.lastFrame = 0; this.grid = document.createElement("canvas");
    new ResizeObserver(() => this.resize()).observe(canvas);
    this.bind();
    requestAnimationFrame(t => this.frame(t));
  }

  static icon(c, type, x, y, scale, color) {          // glifi di icons.js (griglia 24x24)
    const glyph = GLYPHS[type] || GLYPHS.Sconosciuto;
    const path = new Path2D(glyph.d);
    c.save();
    c.translate(x, y); c.scale(scale, scale); c.translate(-12, -12);
    c.fillStyle = c.strokeStyle = color; c.lineWidth = 2; c.lineCap = c.lineJoin = "round";
    if (glyph.f) c.fill(path, "evenodd"); else c.stroke(path);
    c.restore();
  }

  // acceso/spento a circa 1,4 Hz (sotto la soglia di rischio fotosensibile)
  static blinkOn(time) { return time % 700 < 420; }

  static hash(text) { let h = 2166136261; for (const c of text) h = Math.imul(h ^ c.charCodeAt(0), 16777619); return (h >>> 0) / 4294967296; }

  resize() {
    const size = this.canvas.getBoundingClientRect(), ratio = window.devicePixelRatio || 1;
    if (!size.width) return;
    this.width = size.width; this.height = size.height; this.ratio = ratio;
    this.canvas.width = this.grid.width = Math.round(size.width * ratio);
    this.canvas.height = this.grid.height = Math.round(size.height * ratio);
    this.sprites.clear();
    this.dirtyGrid = true;
    this.layout();
  }

  get center() { return [this.width / 2, this.height / 2]; }
  get radius() { return Math.max(60, Math.min(this.width, this.height) / 2 - 38) * this.zoom; }

  position(contact) {
    const [cx, cy] = this.center;
    return [cx + contact.x * this.radius, cy + contact.y * this.radius];
  }

  // Posizioni: quelle scelte dall'utente restano; le altre si calcolano evitando sovrapposizioni.
  layout() {
    if (!this.width) return;
    const r = this.radius, placed = [[0, 0]];
    const list = [...this.contacts.values()].sort((a, b) => a.id.localeCompare(b.id, undefined, { numeric: true }));
    for (const contact of list) if (this.pinned[contact.id]) { [contact.x, contact.y] = this.pinned[contact.id]; placed.push([contact.x, contact.y]); }
    for (const contact of list) {
      if (this.pinned[contact.id]) continue;
      let x = 0, y = 0;
      for (let step = 0; step < 48; step++) {
        const angle = contact.angle + Math.ceil(step / 2) * (step % 2 ? 1 : -1) * 0.17;
        const range = contact.range - (step > 24 ? 0.18 : 0);
        x = Math.sin(angle) * range; y = -Math.cos(angle) * range;
        if (!placed.some(p => Math.hypot((p[0] - x) * r, (p[1] - y) * r * 1.15) < TOKEN * 4)) break;
      }
      contact.x = x; contact.y = y; placed.push([x, y]);
    }
  }

  // hosts: dispositivi scoperti; events: eventi recenti; networks: reti Wi-Fi aperte; self: IP locali
  update(hosts, events, networks, self) {
    const next = new Map(), now = performance.now(), clockNow = Date.now() / 1000;
    this.self = new Set(self);
    this.selfAlarm = "";
    const add = (id, data) => {
      const old = this.contacts.get(id);
      const contact = { ...data, id, x: old ? old.x : 0, y: old ? old.y : 0, lit: old ? old.lit : 0, events: [], severity: "NORMAL", attack: "" };
      next.set(id, contact);
      if (!old && this.primed) this.acquisitions.push({ id, start: now });
      return contact;
    };
    for (const h of hosts) {
      if (h.self) { this.self.add(h.ip); continue; }
      const latency = h.latency < 0 ? null : Math.log10(1 + h.latency) / Math.log10(301);
      const last = Number(h.ip.split(".")[3] || 0);
      add(h.ip, { ip: h.ip, label: h.name || h.ip, type: h.type, host: h,
        angle: (last / 256) * Math.PI * 2 + Radar.hash(h.ip) * 0.02,
        range: latency === null ? 0.76 : 0.4 + Math.min(1, latency) * 0.42 });
    }
    for (const n of networks)
      add(n.bssid, { ip: n.bssid, label: n.ssid, type: "Rete Wi-Fi aperta", wifi: n, angle: Radar.hash(n.bssid) * Math.PI * 2, range: 0.82 });
    for (const e of events) {
      for (const ip of [e.src, e.dst]) {
        if (!ip || this.self.has(ip) || next.has(ip) || /^(127\.|::1|224\.|239\.|255\.)/.test(ip) || ip.endsWith(".255")) continue;
        add(ip, { ip, label: ip, type: "Sorgente esterna", angle: Radar.hash(ip) * Math.PI * 2, range: 0.82 });
      }
      const recent = clockNow - e.last_seen < ALARM_SECONDS;
      // Uno scanner che e' questo PC (prova dell'utente) fa lampeggiare il centro.
      if (recent && this.self.has(e.src) && ATTACK_TAG[e.category]) this.selfAlarm = ATTACK_TAG[e.category];
      const target = next.get(e.src) && !this.self.has(e.src) ? next.get(e.src) : next.get(e.dst);
      if (!target) continue;
      target.events.push(e);
      if (SEVERITY_ORDER.indexOf(e.severity) > SEVERITY_ORDER.indexOf(target.severity)) target.severity = e.severity;
      if (recent && target.id === e.src && ATTACK_TAG[e.category] && SEVERITY_ORDER.indexOf(e.severity) >= 2) target.attack = ATTACK_TAG[e.category];
    }
    this.contacts = next;
    this.primed = true;
    this.layout();
    if (this.drag && this.drag.contact) {       // l'aggiornamento non deve strappare il contatto di mano
      const held = next.get(this.drag.contact.id);
      if (held) { held.x = this.drag.contact.x; held.y = this.drag.contact.y; this.drag.contact = held; }
    }
  }

  // Un evento reale nuovo o ripartito: onda, collegamento e, per scansioni e attacchi, aggancio completo.
  alert(event) {
    const now = performance.now(), color = SEVERITY_COLOR[event.severity] || "#7dd3fc";
    this.waves.push({ id: this.contacts.has(event.src) ? event.src : event.dst, color, start: now, life: 2600 });
    if (event.src || event.dst) {
      this.links = this.links.filter(l => l.src !== event.src || l.dst !== event.dst);
      this.links.push({ src: event.src, dst: event.dst, color, start: now, life: 9000 });
    }
    this.links = this.links.slice(-40); this.waves = this.waves.slice(-30);
    const tag = ATTACK_TAG[event.category];
    if (!tag) return;
    const key = event.src || event.dst;
    // Una stessa scansione produce piu' classificazioni insieme: un solo aggancio.
    if (this.intrusions.some(i => i.key === key && now - i.start < 4000)) return;
    this.intrusions = this.intrusions.filter(i => i.key !== key).slice(-2);
    this.intrusions.push({ key, src: event.src, dst: event.dst, tag, name: event.name, start: now });
  }

  point(ip) {
    const contact = this.contacts.get(ip);
    return contact ? this.position(contact) : this.self && this.self.has(ip) ? this.center : null;
  }

  // ------------------------------------------------------------------ disegno statico

  drawGrid() {
    const g = this.grid.getContext("2d"), [cx, cy] = this.center, r = this.radius, turn = Math.PI * 2;
    g.setTransform(this.ratio, 0, 0, this.ratio, 0, 0);
    g.clearRect(0, 0, this.width, this.height);
    const halo = g.createRadialGradient(cx, cy, r * .85, cx, cy, r * 1.4);
    halo.addColorStop(0, "#19e3b04a"); halo.addColorStop(.45, "#1d8cff1c"); halo.addColorStop(1, "#1d8cff00");
    g.fillStyle = halo; g.fillRect(0, 0, this.width, this.height);

    const face = g.createRadialGradient(cx, cy, 0, cx, cy, r);
    face.addColorStop(0, "#0f4a44"); face.addColorStop(.45, "#093040"); face.addColorStop(.8, "#061a30"); face.addColorStop(1, "#0a2240");
    g.fillStyle = face; dot(g, cx, cy, r);
    g.font = "11px Consolas, monospace"; g.textAlign = "center"; g.textBaseline = "middle";
    for (const [ms, label] of [[1, "1 ms"], [10, "10 ms"], [50, "50 ms"], [300, "300 ms"]]) {
      const ring = r * (0.4 + Math.log10(1 + ms) / Math.log10(301) * 0.42);
      g.strokeStyle = "#2ee6a018"; g.lineWidth = 5; g.beginPath(); g.arc(cx, cy, ring, 0, turn); g.stroke();
      g.strokeStyle = "#2ee6a070"; g.lineWidth = 1; g.stroke();
      g.fillStyle = "#051722"; box(g, cx + 6, cy - ring - 8, 44, 15, 7); g.fill();
      g.fillStyle = "#8fc9bd"; g.fillText(label, cx + 28, cy - ring);
    }
    for (let d = 0; d < 360; d += 30) {
      const a = d * Math.PI / 180;
      const spoke = g.createLinearGradient(cx, cy, cx + Math.sin(a) * r, cy - Math.cos(a) * r);
      spoke.addColorStop(0, "#38bdf800"); spoke.addColorStop(1, d % 90 ? "#38bdf830" : "#5eead480");
      g.strokeStyle = spoke; g.lineWidth = 1; line(g, cx, cy, cx + Math.sin(a) * r, cy - Math.cos(a) * r);
    }

    // ghiera metallica
    const metal = g.createLinearGradient(cx - r, cy - r, cx + r, cy + r);
    metal.addColorStop(0, "#2b4f73"); metal.addColorStop(.3, "#0b1a2e"); metal.addColorStop(.55, "#1f4466"); metal.addColorStop(.8, "#081425"); metal.addColorStop(1, "#2b5f7d");
    g.strokeStyle = metal; g.lineWidth = 24; g.beginPath(); g.arc(cx, cy, r + 12, 0, turn); g.stroke();
    g.shadowColor = "#38e8ff"; g.shadowBlur = 14;
    g.strokeStyle = "#62e6ff"; g.lineWidth = 2; g.beginPath(); g.arc(cx, cy, r, 0, turn); g.stroke();
    g.shadowBlur = 0;
    g.strokeStyle = "#5eead455"; g.lineWidth = 1; g.beginPath(); g.arc(cx, cy, r + 24, 0, turn); g.stroke();
    for (let d = 0; d < 360; d += 2) {
      const a = d * Math.PI / 180, length = d % 30 === 0 ? 11 : d % 10 === 0 ? 7 : 4;
      g.strokeStyle = d % 30 === 0 ? "#d5f6ff" : "#5a93b4"; g.lineWidth = d % 30 === 0 ? 2 : 1;
      line(g, cx + Math.sin(a) * (r + 2), cy - Math.cos(a) * (r + 2), cx + Math.sin(a) * (r + 2 + length), cy - Math.cos(a) * (r + 2 + length));
    }
    g.fillStyle = "#cfe9f7"; g.font = "bold 11px Consolas, monospace";
    for (let d = 0; d < 360; d += 30) {
      const a = d * Math.PI / 180;
      g.fillText(d % 90 ? String(d).padStart(3, "0") : "NESO"[d / 90], cx + Math.sin(a) * (r + 18), cy - Math.cos(a) * (r + 18));
    }
    for (let q = 0; q < 4; q++) {                                            // staffe esterne
      g.strokeStyle = "#38bdf8aa"; g.lineWidth = 3;
      g.beginPath(); g.arc(cx, cy, r + 31, q * turn / 4 + .55, q * turn / 4 + 1.02); g.stroke();
    }
    this.dirtyGrid = false;
  }

  // Gettone di un sistema: disegnato una volta e poi riutilizzato.
  sprite(type, color, hostile) {
    const key = `${type}|${color}|${hostile}`;
    let image = this.sprites.get(key);
    if (image) return image;
    image = document.createElement("canvas");
    image.width = image.height = SPRITE * this.ratio;
    const c = image.getContext("2d"), m = SPRITE / 2;
    c.scale(this.ratio, this.ratio);
    c.shadowColor = "#000000aa"; c.shadowBlur = 8; c.shadowOffsetY = 3;
    c.fillStyle = hostile ? "#c4122f" : "#0a1a2c"; dot(c, m, m, TOKEN);
    c.shadowColor = "transparent"; c.shadowBlur = c.shadowOffsetY = 0;
    c.strokeStyle = color; c.lineWidth = 2; c.beginPath(); c.arc(m, m, TOKEN, 0, Math.PI * 2); c.stroke();
    Radar.icon(c, type, m, m, 1, hostile ? "#ffffff" : TYPE_COLOR[type] || color);
    this.sprites.set(key, image);
    return image;
  }

  // ------------------------------------------------------------------ fotogramma

  frame(time) {
    requestAnimationFrame(t => this.frame(t));
    if (document.hidden || !this.width || !this.canvas.offsetParent) { this.lastFrame = 0; return; }
    if (this.lastFrame && time - this.lastFrame < (this.low ? 66 : 15.5)) return;   // al massimo 60 fps
    const delta = this.lastFrame ? Math.min(.2, (time - this.lastFrame) / 1000) : 0;
    this.lastFrame = time;
    const before = this.angle, turning = this.active && this.sweeping;
    if (turning) this.angle = (this.angle + delta * Math.PI * 2 / SWEEP_SECONDS) % (Math.PI * 2);
    if (this.angle < before) this.onSweep();
    if (this.dirtyGrid) this.drawGrid();

    const c = this.ctx, [cx, cy] = this.center, r = this.radius;
    c.setTransform(1, 0, 0, 1, 0, 0);
    c.clearRect(0, 0, this.canvas.width, this.canvas.height);
    c.drawImage(this.grid, 0, 0);
    c.setTransform(this.ratio, 0, 0, this.ratio, 0, 0);

    if (turning) this.drawSweep(c, cx, cy, r);
    this.drawLinks(c, time);
    this.drawSelf(c, time, cx, cy);
    this.drawContacts(c, time, before, turning ? delta : 0);
    this.drawEffects(c, time);
    this.drawIntrusions(c, time);
  }

  drawSweep(c, cx, cy, r) {
    // Scia cinematografica: dissolvenza esponenziale lunga, fosforo che sfuma da menta a verde-azzurro,
    // bordo anteriore morbido, luce additiva e fascio che si spegne verso il centro.
    const trail = this.low ? 2.4 : 3.4, turn = Math.PI * 2;      // radianti di persistenza
    const start = this.angle - Math.PI / 2;
    c.save();
    c.globalCompositeOperation = "lighter";
    if (c.createConicGradient) {
      const gradient = c.createConicGradient(start - trail, cx, cy), end = trail / turn, steps = this.low ? 8 : 18;
      for (let i = 0; i <= steps; i++) {
        const t = i / steps, a = Math.pow(t, 3.2);               // curva di decadimento: coda quasi invisibile, testa intensa
        const g = Math.round(230 - 40 * t), b = Math.round(160 + 56 * (1 - t) * t * 2 + 40 * t);
        const alpha = Math.round(a * (this.low ? 64 : 120)).toString(16).padStart(2, "0");
        gradient.addColorStop(end * t, `#${Math.round(30 + 110 * t * t).toString(16).padStart(2, "0")}${g.toString(16).padStart(2, "0")}${Math.min(255, b).toString(16).padStart(2, "0")}${alpha}`);
      }
      gradient.addColorStop(Math.min(1, end + .0025), "#2ee6a000");   // bordo anteriore sfumato, non netto
      gradient.addColorStop(1, "#2ee6a000");
      c.fillStyle = gradient; dot(c, cx, cy, r);
      if (!this.low) {                                            // alone interno: il fascio sembra emettere luce dal centro
        const halo = c.createRadialGradient(cx, cy, 0, cx, cy, r);
        halo.addColorStop(0, "#2ee6a000"); halo.addColorStop(.55, "#2ee6a000"); halo.addColorStop(1, "#5cffc01f");
        c.save(); c.beginPath(); c.moveTo(cx, cy); c.arc(cx, cy, r, start - .55, start + .01); c.closePath(); c.clip();
        c.fillStyle = halo; dot(c, cx, cy, r); c.restore();
      }
    }
    const x = cx + Math.sin(this.angle) * r, y = cy - Math.cos(this.angle) * r;
    const beam = c.createLinearGradient(cx, cy, x, y);          // la linea nasce dal nulla al centro e si accende verso il bordo
    beam.addColorStop(0, "#dcfff200"); beam.addColorStop(.35, "#9dffd848"); beam.addColorStop(1, "#eafff2f0");
    if (!this.low) { c.strokeStyle = "#3dffb826"; c.lineWidth = 16; line(c, cx, cy, x, y); c.strokeStyle = "#5cffc040"; c.lineWidth = 7; line(c, cx, cy, x, y); }
    c.strokeStyle = beam; c.lineWidth = 1.6; line(c, cx, cy, x, y);
    if (!this.low) {                                            // bagliore sulla punta
      const glow = c.createRadialGradient(x, y, 0, x, y, 22);
      glow.addColorStop(0, "#ffffffcc"); glow.addColorStop(.25, "#9dffd860"); glow.addColorStop(1, "#2ee6a000");
      c.fillStyle = glow; dot(c, x, y, 22);
    }
    c.restore();
    dot(c, x, y, 2.6, "#ffffff");
  }

  drawSelf(c, time, cx, cy) {
    const alarm = this.selfAlarm, on = Radar.blinkOn(time), color = alarm ? "#ffab1f" : "#2ee6a0";
    const pulse = (time % 2400) / 2400;
    if (!this.low) { c.strokeStyle = color; c.globalAlpha = 1 - pulse; c.lineWidth = 1.5; c.beginPath(); c.arc(cx, cy, TOKEN + pulse * 26, 0, 7); c.stroke(); c.globalAlpha = 1; }
    if (alarm && on) { c.fillStyle = "#ffab1f55"; dot(c, cx, cy, TOKEN + 20); }
    const type = navigator.platform.startsWith("Win") ? "Windows" : "Linux/Unix";
    c.drawImage(this.sprite(type, color, false), cx - SPRITE / 2, cy - SPRITE / 2, SPRITE, SPRITE);
    this.card(c, cx, cy + TOKEN + 8, color, alarm ? [["QUESTO PC", "#ffffff"], [`${alarm} DA QUESTO PC`, color]] : [["QUESTO PC", "#ffffff"]]);
  }

  // Etichetta arrotondata sotto un gettone.
  card(c, x, y, color, lines, fill = "#061120e8") {
    c.textAlign = "center"; c.textBaseline = "middle";
    const fonts = lines.map((_, i) => i === 0 ? "bold 11px Segoe UI, sans-serif" : "11px Segoe UI, sans-serif");
    const width = Math.max(...lines.map(([text], i) => { c.font = fonts[i]; return c.measureText(text).width; })) + 16;
    const height = lines.length * 14 + 5;
    c.fillStyle = fill; box(c, x - width / 2, y, width, height, 7); c.fill();
    c.strokeStyle = color + "99"; c.lineWidth = 1; c.stroke();
    lines.forEach(([text, ink], i) => { c.font = fonts[i]; c.fillStyle = ink; c.fillText(text, x, y + 10 + i * 14); });
  }

  drawContacts(c, time, before, delta) {
    const list = [...this.contacts.values()].sort((a, b) => (a.attack ? 1 : 0) - (b.attack ? 1 : 0));
    const on = Radar.blinkOn(time);
    for (const contact of list) {
      const [x, y] = this.position(contact);
      const bearing = (Math.atan2(contact.x, -contact.y) + Math.PI * 2) % (Math.PI * 2);
      if (delta && (bearing - before + Math.PI * 4) % (Math.PI * 2) <= delta * Math.PI * 2 / SWEEP_SECONDS + .001) contact.lit = time;
      const since = contact.lit ? time - contact.lit : Infinity;
      const color = TYPE_COLOR[contact.type] || "#8aa0b5", flash = contact.attack && on;
      const hit = this.intrusions.find(i => i.src === contact.id);
      const pop = hit && time - hit.start < 700 ? 1 + .45 * Math.sin((time - hit.start) / 700 * Math.PI) : 1;

      if (since < 900 && !this.low) {                 // eco del passaggio della scansione
        const t = since / 900;
        c.strokeStyle = color; c.globalAlpha = 1 - t; c.lineWidth = 2;
        c.beginPath(); c.arc(x, y, TOKEN + t * 22, 0, 7); c.stroke(); c.globalAlpha = 1;
      }
      if (flash) {
        const glow = c.createRadialGradient(x, y, TOKEN, x, y, TOKEN * 2.7);
        glow.addColorStop(0, "#ff1f3dcc"); glow.addColorStop(1, "#ff1f3d00");
        c.fillStyle = glow; dot(c, x, y, TOKEN * 2.7);
      }
      const skull = contact.attack && contact.type === "Sorgente esterna";
      const image = this.sprite(skull ? "Teschio" : contact.type, contact.attack ? "#ff1f3d" : color, Boolean(flash));
      const size = SPRITE * pop;
      c.drawImage(image, x - size / 2, y - size / 2, size, size);

      if (!contact.attack && SEVERITY_ORDER.indexOf(contact.severity) >= 2) {      // bersaglio da controllare
        c.strokeStyle = SEVERITY_COLOR[contact.severity]; c.lineWidth = 2;
        c.setLineDash([6, 5]); c.beginPath(); c.arc(x, y, TOKEN + 8, 0, 7); c.stroke(); c.setLineDash([]);
      }
      if (contact.id === this.selected) {
        c.strokeStyle = "#ffffff"; c.lineWidth = 2;
        for (let q = 0; q < 4; q++) { c.beginPath(); c.arc(x, y, TOKEN + 13, q * Math.PI / 2 + time / 900, q * Math.PI / 2 + time / 900 + .8); c.stroke(); }
      }
      if (this.pinned[contact.id]) { c.fillStyle = "#ffffff"; dot(c, x - TOKEN * .75, y - TOKEN * .75, 3); }
      c.textAlign = "center"; c.textBaseline = "middle";
      if (contact.events.length > 1) {
        c.fillStyle = SEVERITY_COLOR[contact.severity]; dot(c, x + TOKEN * .8, y - TOKEN * .8, 9);
        c.fillStyle = "#04101c"; c.font = "bold 11px Segoe UI"; c.fillText(Math.min(99, contact.events.length), x + TOKEN * .8, y - TOKEN * .8 + .5);
      }
      const cut = text => text.length > 22 ? text.slice(0, 21) + "…" : text;
      const kind = `⚠ ${contact.attack}`;
      if (contact.attack)
        this.card(c, x, y + TOKEN + 8, "#ff1f3d", [[kind, "#ffffff"], [cut(contact.label), "#ffffff"]], on ? "#d60f2c" : "#4a0913");
      else {
        c.font = "11px Segoe UI, sans-serif"; c.textAlign = "center"; c.textBaseline = "middle";
        c.shadowColor = "#000"; c.shadowBlur = 4; c.fillStyle = "#cfe0ee";
        c.fillText(cut(contact.label), x, y + TOKEN + 12);
        c.shadowBlur = 0;
      }
    }
  }

  drawLinks(c, time) {
    this.links = this.links.filter(l => time - l.start < l.life);
    for (const link of this.links) {
      const from = this.point(link.src), to = this.point(link.dst) || this.center;
      if (!from || (from[0] === to[0] && from[1] === to[1])) continue;
      const age = (time - link.start) / link.life, bend = this.bend(from, to);
      c.globalAlpha = 1 - age;
      c.strokeStyle = link.color; c.lineWidth = 1.8; c.setLineDash([7, 6]); c.lineDashOffset = -time / 40;
      c.beginPath(); c.moveTo(...from); c.quadraticCurveTo(bend[0], bend[1], to[0], to[1]); c.stroke(); c.setLineDash([]);
      if (!this.low) this.comets(c, time - link.start, from, bend, to, link.color, 4);
      c.globalAlpha = 1;
    }
  }

  bend(from, to) { return [(from[0] + to[0]) / 2 + (to[1] - from[1]) * .22, (from[1] + to[1]) / 2 - (to[0] - from[0]) * .22]; }

  comets(c, elapsed, from, bend, to, color, count) {          // particelle con scia, da sorgente a destinazione
    const at = t => { const u = 1 - t; return [u * u * from[0] + 2 * u * t * bend[0] + t * t * to[0], u * u * from[1] + 2 * u * t * bend[1] + t * t * to[1]]; };
    const alpha = c.globalAlpha;
    for (let i = 0; i < count; i++) {
      const head = (elapsed / 1000 + i / count) % 1;
      for (let k = 0; k < 5; k++) {
        const t = head - k * .022;
        if (t < 0) break;
        c.globalAlpha = alpha * (1 - k / 5);
        c.fillStyle = color; dot(c, ...at(t), 3.4 - k * .5);
      }
    }
    c.globalAlpha = alpha;
  }

  drawEffects(c, time) {
    this.waves = this.waves.filter(w => time - w.start < w.life);
    for (const wave of this.waves) {
      const at = this.point(wave.id) || this.center, t = (time - wave.start) / wave.life;
      c.strokeStyle = wave.color; c.lineWidth = 2;
      for (let i = 0; i < (this.low ? 1 : 3); i++) {
        const p = t * 1.6 - i * .2;
        if (p <= 0 || p >= 1) continue;
        c.globalAlpha = 1 - p; c.beginPath(); c.arc(at[0], at[1], TOKEN + p * 80, 0, Math.PI * 2); c.stroke();
      }
      c.globalAlpha = 1;
    }
    this.acquisitions = this.acquisitions.filter(a => time - a.start < 1400);
    for (const item of this.acquisitions) {          // aggancio di un nuovo sistema
      const at = this.point(item.id);
      if (at) this.brackets(c, at, Math.min(1, (time - item.start) / 700), "#7dd3fc", 1 - Math.pow((time - item.start) / 1400, 2));
    }
  }

  brackets(c, at, t, color, alpha) {
    const s = 80 - 48 * (1 - Math.pow(1 - t, 3));
    c.strokeStyle = color; c.globalAlpha = Math.max(0, alpha); c.lineWidth = 3;
    for (const [dx, dy] of [[-1, -1], [1, -1], [1, 1], [-1, 1]])
      line(c, at[0] + dx * s, at[1] + dy * (s - 13), at[0] + dx * s, at[1] + dy * s, at[0] + dx * (s - 13), at[1] + dy * s);
    c.globalAlpha = 1;
  }

  // Animazione completa di una scansione o di un attacco: si ripete a ogni ripartenza.
  drawIntrusions(c, time) {
    this.intrusions = this.intrusions.filter(i => time - i.start < INTRUSION_MS);
    const [cx, cy] = this.center, r = this.radius, turn = Math.PI * 2;
    this.intrusions.forEach((hit, index) => {
      const age = time - hit.start, fade = Math.min(1, (INTRUSION_MS - age) / 700);
      const own = this.self && this.self.has(hit.src), color = own ? "#ffab1f" : "#ff1f3d";
      const from = this.point(hit.src) || this.point(hit.dst) || this.center, to = this.point(hit.dst) || this.center;

      if (age < 900) {                                 // lampo sul bordo del quadrante, una volta sola
        c.globalAlpha = 1 - age / 900; c.strokeStyle = color; c.lineWidth = 18;
        c.beginPath(); c.arc(cx, cy, r - 9, 0, turn); c.stroke(); c.globalAlpha = 1;
      }
      for (let i = 0; i < (this.low ? 2 : 5); i++) {   // onde d'urto
        const t = (age - i * 320) / 1500;
        if (t <= 0 || t >= 1) continue;
        c.globalAlpha = (1 - t) * fade; c.strokeStyle = color; c.lineWidth = 5 * (1 - t) + 1;
        c.beginPath(); c.arc(from[0], from[1], TOKEN + t * 150, 0, turn); c.stroke();
      }
      c.globalAlpha = 1;
      this.brackets(c, from, Math.min(1, age / 800), color, fade);
      c.save(); c.translate(...from); c.rotate(age / 450); c.globalAlpha = fade;          // mirino rotante
      c.strokeStyle = color; c.lineWidth = 2.5;
      const reticle = TOKEN + 12 + Math.max(0, 1 - age / 800) * 60;
      for (let q = 0; q < 3; q++) { c.beginPath(); c.arc(0, 0, reticle, q * turn / 3, q * turn / 3 + 1.2); c.stroke(); }
      c.restore();

      if (from[0] !== to[0] || from[1] !== to[1]) {    // raggio verso il bersaglio
        const grow = Math.max(0, Math.min(1, (age - 500) / 500));
        if (grow > 0) {
          const bend = this.bend(from, to);
          c.globalAlpha = fade; c.setLineDash([grow * Math.hypot(to[0] - from[0], to[1] - from[1]) * 1.15, 6000]);
          for (const [ink, width] of [[color + "55", 10], [color, 2.5]]) {
            c.strokeStyle = ink; c.lineWidth = width;
            c.beginPath(); c.moveTo(...from); c.quadraticCurveTo(bend[0], bend[1], to[0], to[1]); c.stroke();
          }
          c.setLineDash([]);
          if (grow >= 1) {
            if (!this.low) this.comets(c, age, from, bend, to, "#ffffff", 3);
            const t = (age - 1000) % 700 / 700;
            c.globalAlpha = (1 - t) * fade; c.strokeStyle = color; c.lineWidth = 3;
            c.beginPath(); c.arc(to[0], to[1], TOKEN + t * 30, 0, turn); c.stroke();
          }
          c.globalAlpha = 1;
        }
      }

      // cartello
      const slide = Math.min(1, age / 350), y = cy - r + 16 + index * 40 - (1 - slide) * 30;
      const text = `⚠  ${hit.tag} RILEVATO  ·  ${hit.src || "più sorgenti"}${hit.dst ? "  →  " + hit.dst : ""}`;
      c.globalAlpha = fade * slide;
      c.font = "bold 13px Segoe UI, sans-serif"; c.textAlign = "center"; c.textBaseline = "middle";
      const width = c.measureText(text).width + 34;
      c.fillStyle = own ? "#3a2400f2" : "#3d0610f2"; box(c, cx - width / 2, y, width, 32, 16); c.fill();
      c.strokeStyle = color; c.lineWidth = 2; c.stroke();
      c.fillStyle = "#ffffff"; c.fillText(text, cx, y + 16.5);
      c.globalAlpha = 1;
    });
  }

  // lo zoom resta centrato: il quadrante non si sposta mai
  setZoom(value) { this.zoom = Math.max(.6, Math.min(3, value)); this.dirtyGrid = true; this.layout(); }
  reset() { this.setZoom(1); }
  arrange() { this.pinned = {}; this.layout(); this.onMove(this.pinned); }

  hit(x, y) {
    let best = null, distance = TOKEN + 6;
    for (const contact of this.contacts.values()) {
      const [cx, cy] = this.position(contact), d = Math.hypot(cx - x, cy - y);
      if (d < distance) { best = contact; distance = d; }
    }
    return best;
  }

  bind() {
    const at = e => { const b = this.canvas.getBoundingClientRect(); return [e.clientX - b.left, e.clientY - b.top]; };
    this.canvas.addEventListener("pointerdown", e => {
      if (e.button !== 0) return;
      const [x, y] = at(e);
      this.drag = { contact: this.hit(x, y), x, y, moved: false };
      this.canvas.setPointerCapture(e.pointerId);
    });
    this.canvas.addEventListener("pointermove", e => {
      const [x, y] = at(e), drag = this.drag;
      if (drag && drag.contact) {
        if (!drag.moved && Math.hypot(x - drag.x, y - drag.y) <= 4) return;
        drag.moved = true;
        const [cx, cy] = this.center, r = this.radius;
        let px = (x - cx) / r, py = (y - cy) / r;
        const far = Math.hypot(px, py);
        if (far > 1) { px /= far; py /= far; }          // resta dentro il quadrante
        drag.contact.x = px; drag.contact.y = py;
        this.pinned[drag.contact.id] = [Math.round(px * 1e4) / 1e4, Math.round(py * 1e4) / 1e4];
        this.canvas.style.cursor = "grabbing";
        this.onHover(null);
        return;
      }
      const contact = this.hit(x, y);
      this.canvas.style.cursor = contact ? "grab" : "default";
      this.onHover(contact, e.clientX, e.clientY);
    });
    this.canvas.addEventListener("pointerup", () => {
      const drag = this.drag;
      this.drag = null;
      if (!drag) return;
      if (drag.moved) this.onMove(this.pinned);
      else { this.selected = drag.contact ? drag.contact.id : ""; this.onSelect(drag.contact); }
    });
    this.canvas.addEventListener("pointercancel", () => { this.drag = null; });
    this.canvas.addEventListener("pointerleave", () => this.onHover(null));
  }
}
