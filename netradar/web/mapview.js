"use strict";
// Mappa del mondo (Natural Earth, proiezione equirettangolare) con la provenienza degli attacchi rilevati.
const SCAN_COLOR = "#facc15", ATTACK_COLOR = "#ff1f3d";
const MAP_TOP = 84, MAP_BOTTOM = -58, SCAN_MS = 7000;

class WorldMap {
  constructor(canvas, tooltip, onSelect) {
    this.onSelect = onSelect; this.canvas = canvas; this.ctx = canvas.getContext("2d"); this.tooltip = tooltip;
    this.base = document.createElement("canvas");
    this.countries = []; this.byCode = new Map(); this.attacks = new Map(); this.scans = new Map(); this.home = "IT"; this.homePos = null; this.last = 0;
    new ResizeObserver(() => this.resize()).observe(canvas);
    this.zoom = 1; this.pan = [0, 0]; this.drag = null;
    this.follow = true; this.holdUntil = 0; this.saved = null;   // inseguimento dell'attacco in corso       // pan: spostamento in pixel dal centro
    const at = e => { const b = canvas.getBoundingClientRect(); return [e.clientX - b.left, e.clientY - b.top]; };
    canvas.addEventListener("wheel", e => { e.preventDefault(); this.hold(); this.zoomBy(Math.exp(-e.deltaY * .0016), ...at(e)); }, { passive: false });
    canvas.addEventListener("dblclick", e => { this.hold(); this.zoomBy(2, ...at(e)); });
    canvas.addEventListener("pointerdown", e => {
      if (e.button !== 0) return;
      this.hold();
      this.drag = at(e);
      this.press = at(e);          // per distinguere il clic dal trascinamento
      canvas.setPointerCapture(e.pointerId);
    });
    canvas.addEventListener("pointermove", e => {
      if (!this.drag) return this.point(e);
      const [x, y] = at(e);
      this.move(this.pan[0] + x - this.drag[0], this.pan[1] + y - this.drag[1]);
      this.drag = [x, y];
      this.tooltip.hidden = true;
      canvas.style.cursor = "grabbing";
    });
    canvas.addEventListener("pointerup", e => {
      const [x, y] = at(e);
      if (this.drag && Math.hypot(x - this.press[0], y - this.press[1]) < 5) {
        const attack = this.attackAt(x, y);
        if (attack) { this.tooltip.hidden = true; this.onSelect(attack, this.byCode.get(attack.code)?.n || attack.code); }
      }
    });
    for (const end of ["pointerup", "pointercancel"]) canvas.addEventListener(end, () => { this.drag = null; canvas.style.cursor = "grab"; });
    canvas.addEventListener("pointerleave", () => { this.tooltip.hidden = true; });
    requestAnimationFrame(t => this.frame(t));
  }

  async load() {
    if (this.countries.length) return;
    this.countries = await (await fetch("/world.json")).json();
    for (const c of this.countries) if (c.c && (!this.byCode.has(c.c) || c.a < this.byCode.get(c.c).a)) this.byCode.set(c.c, c);
    this.dirty = true;
  }

  update(data) {
    this.home = data.home;
    this.homePos = data.home_pos;
    this.homeAcc = data.home_acc;
    this.attacks = new Map(data.countries.map(c => [c.code, c]));
    // Ogni scansione attiva negli ultimi 5 minuti viene animata; se riparte, l'animazione ricomincia.
    const now = performance.now(), keys = new Set();
    for (const scan of data.scans || []) {
      const key = `${scan.src}>${scan.dst}`, old = this.scans.get(key);
      if (keys.has(key) || data.now - scan.last_seen > 300) continue;
      keys.add(key);
      const restart = !old || (scan.last_seen > old.scan.last_seen && now - old.start > SCAN_MS);
      this.scans.set(key, { scan: restart ? scan : old.scan, start: restart ? now : old.start });
    }
    for (const key of [...this.scans.keys()]) if (!keys.has(key)) this.scans.delete(key);
    this.dirty = true;
  }

  resize() {
    const box = this.canvas.getBoundingClientRect(), ratio = window.devicePixelRatio || 1;
    if (!box.width) return;
    this.width = box.width; this.height = box.height; this.ratio = ratio;
    this.canvas.width = this.base.width = Math.round(box.width * ratio);
    this.canvas.height = this.base.height = Math.round(box.height * ratio);
    this.fit = Math.min(box.width / 360, box.height / (MAP_TOP - MAP_BOTTOM));
    this.move(...this.pan);
  }

  // Sposta la mappa senza lasciare che esca dal riquadro.
  move(x, y) {
    if (!this.width) return;
    this.scale = this.fit * this.zoom;
    const limit = (map, view) => Math.max(0, (map - view) / 2);
    const mx = limit(360 * this.scale, this.width), my = limit((MAP_TOP - MAP_BOTTOM) * this.scale, this.height);
    this.pan = [Math.max(-mx, Math.min(mx, x)), Math.max(-my, Math.min(my, y))];
    this.left = (this.width - 360 * this.scale) / 2 + this.pan[0];
    this.top = (this.height - (MAP_TOP - MAP_BOTTOM) * this.scale) / 2 + this.pan[1];
    this.dirty = true;
  }

  // Ingrandisce tenendo fermo il punto (x, y); senza punto, il centro.
  zoomBy(factor, x = this.width / 2, y = this.height / 2) {
    const old = this.zoom;
    this.zoom = Math.max(1, Math.min(30, old * factor));
    const k = this.zoom / old, dx = x - this.width / 2, dy = y - this.height / 2;
    this.move(dx - (dx - this.pan[0]) * k, dy - (dy - this.pan[1]) * k);
  }

  reset() { this.zoom = 1; this.move(0, 0); }

  hold() { this.holdUntil = performance.now() + 20000; this.saved = null; }

  // Inquadratura che contiene sorgente e bersaglio dell'attacco.
  framing(scan) {
    const spot = code => this.byCode.has(code) ? this.byCode.get(code).p : this.homePoint();
    const a = spot(scan.from), b = spot(scan.to), dx = Math.abs(a[0] - b[0]), dy = Math.abs(a[1] - b[1]);
    const zoom = dx + dy < 1 ? 5 : Math.max(1, Math.min(5, this.width / ((dx * 1.5 + 20) * this.fit), this.height / ((dy * 1.6 + 30) * this.fit)));
    const k = this.fit * zoom, lon = (a[0] + b[0]) / 2, lat = (a[1] + b[1]) / 2 + (dx + dy < 1 ? 0 : dx * .12);
    return { zoom, pan: [-lon * k, (lat - (MAP_TOP + MAP_BOTTOM) / 2) * k] };
  }

  steer(time) {
    if (!this.follow || time < this.holdUntil) return;
    let latest = null;
    for (const item of this.scans.values())
      if (time >= item.start && time - item.start < SCAN_MS + 1500 && (!latest || item.start > latest.start)) latest = item;
    if (latest && !this.saved) this.saved = { zoom: this.zoom, pan: [...this.pan] };
    const goal = latest ? this.framing(latest.scan) : this.saved;
    if (!goal) return;
    const step = (from, to) => from + (to - from) * .12;          // volo morbido
    const zoom = step(this.zoom, goal.zoom), pan = [step(this.pan[0], goal.pan[0]), step(this.pan[1], goal.pan[1])];
    const arrived = Math.abs(zoom - goal.zoom) < .01 && Math.hypot(pan[0] - goal.pan[0], pan[1] - goal.pan[1]) < 1;
    if (arrived) { if (!latest) this.saved = null; return; }
    this.zoom = zoom;
    this.move(...pan);
  }

  homeText() {
    if (!this.homePos) return "TU (centro del paese)";
    const [lon, lat] = this.homePos, acc = this.homeAcc;
    return `TU · ${lat.toFixed(5)}, ${lon.toFixed(5)}` + (!acc ? "" : acc < 1000 ? ` (±${acc} m)` : ` (±${Math.round(acc / 1000)} km)`);
  }

  centerOn([lon, lat], zoom = 8) {
    this.hold();
    this.zoom = zoom;
    const k = this.fit * zoom;
    this.move(-lon * k, (lat - (MAP_TOP + MAP_BOTTOM) / 2) * k);
  }

  homePoint() { return this.homePos || (this.byCode.get(this.home) || { p: [0, 20] }).p; }

  xy(lon, lat) { return [this.left + (lon + 180) * this.scale, this.top + (MAP_TOP - lat) * this.scale]; }

  drawBase() {
    const c = this.base.getContext("2d");
    c.setTransform(this.ratio, 0, 0, this.ratio, 0, 0);
    c.clearRect(0, 0, this.width, this.height);
    c.strokeStyle = "#38bdf816"; c.lineWidth = 1;
    for (let lon = -180; lon <= 180; lon += 30) { c.beginPath(); c.moveTo(...this.xy(lon, MAP_TOP)); c.lineTo(...this.xy(lon, MAP_BOTTOM)); c.stroke(); }
    for (let lat = -30; lat <= 60; lat += 30) { c.beginPath(); c.moveTo(...this.xy(-180, lat)); c.lineTo(...this.xy(180, lat)); c.stroke(); }
    for (const country of this.countries) {
      const attack = country.c && this.attacks.get(country.c);
      country.path = new Path2D();
      for (const ring of country.r) {
        for (let i = 0; i < ring.length; i += 2) country.path[i ? "lineTo" : "moveTo"](...this.xy(ring[i] / 10, ring[i + 1] / 10));
        country.path.closePath();
      }
      c.fillStyle = attack ? (attack.attack ? ATTACK_COLOR : SCAN_COLOR) + "55" : country.c === this.home ? "#12503f" : "#10253b";
      c.fill(country.path);
      c.strokeStyle = attack ? (attack.attack ? ATTACK_COLOR : SCAN_COLOR) : "#2f5a7e"; c.lineWidth = attack ? 1.2 : .6;
      c.stroke(country.path);
    }
    this.dirty = false;
  }

  frame(time) {
    requestAnimationFrame(t => this.frame(t));
    if (document.hidden || !this.width || !this.canvas.offsetParent || time - this.last < 32 || !this.countries.length) return;
    this.last = time;
    this.steer(time);
    if (this.dirty) this.drawBase();
    const c = this.ctx;
    c.setTransform(1, 0, 0, 1, 0, 0); c.clearRect(0, 0, this.canvas.width, this.canvas.height); c.drawImage(this.base, 0, 0);
    c.setTransform(this.ratio, 0, 0, this.ratio, 0, 0);
    const to = this.xy(...this.homePoint());
    for (const attack of this.attacks.values()) {
      const source = this.byCode.get(attack.code);
      if (!source) continue;
      const from = this.xy(...source.p), color = attack.attack ? ATTACK_COLOR : SCAN_COLOR;
      const size = 4 + Math.min(10, Math.log2(1 + attack.events) * 2);
      if (Math.hypot(from[0] - to[0], from[1] - to[1]) > 4) {
        const mid = [(from[0] + to[0]) / 2, Math.min(from[1], to[1]) - Math.abs(from[0] - to[0]) * .22 - 24];
        c.strokeStyle = color + "88"; c.lineWidth = 1.6;
        c.beginPath(); c.moveTo(...from); c.quadraticCurveTo(...mid, ...to); c.stroke();
        for (let k = 0; k < 9; k++) {                       // cometa verso casa
          const t = (time / 2200 + attack.code.charCodeAt(0) / 13) % 1 - k * .014, u = 1 - t;
          if (t < 0) break;
          c.globalAlpha = 1 - k / 9; c.fillStyle = k ? color : "#ffffff";
          c.beginPath(); c.arc(u * u * from[0] + 2 * u * t * mid[0] + t * t * to[0], u * u * from[1] + 2 * u * t * mid[1] + t * t * to[1], 3.4 - k * .28, 0, 7); c.fill();
        }
        c.globalAlpha = 1;
      }
      const pulse = (time % 1600) / 1600;
      c.strokeStyle = color; c.lineWidth = 2; c.globalAlpha = 1 - pulse;
      c.beginPath(); c.arc(...from, size + pulse * 22, 0, 7); c.stroke(); c.globalAlpha = 1;
      c.fillStyle = color; c.beginPath(); c.arc(...from, size, 0, 7); c.fill();
      this.label(c, from[0], from[1] - size - 11, `${source.n} · ${attack.events}`, color);
    }
    this.drawScans(c, time, to);
    c.strokeStyle = "#2ee6a0"; c.lineWidth = 2;
    c.beginPath(); c.arc(...to, 9 + Math.sin(time / 400) * 2, 0, 7); c.stroke();
    c.fillStyle = "#2ee6a0"; c.beginPath(); c.arc(...to, 4, 0, 7); c.fill();
    this.label(c, to[0], to[1] + 22, this.homeText(), "#2ee6a0");
  }

  drawScans(c, time, home) {
    const where = code => this.byCode.has(code) ? this.xy(...this.byCode.get(code).p) : home;
    for (const { scan, start } of this.scans.values()) {
      const age = time - start;
      if (age < 0) continue;
      const active = age < SCAN_MS, color = scan.category === "nmap" ? SCAN_COLOR : ATTACK_COLOR;
      const from = where(scan.from), to = where(scan.to), far = Math.hypot(from[0] - to[0], from[1] - to[1]) > 4;
      if (active) {
        const turn = time / 260;                               // fascio rotante sulla sorgente
        c.fillStyle = color + "55"; c.beginPath(); c.moveTo(...from); c.arc(...from, 48, turn, turn + 1.1); c.fill();
        for (let i = 0; i < 3; i++) {                          // onde sul bersaglio
          const t = ((age + i * 500) % 1500) / 1500;
          c.strokeStyle = color; c.lineWidth = 3 * (1 - t) + 1; c.globalAlpha = 1 - t;
          c.beginPath(); c.arc(...to, 10 + t * 55, 0, 7); c.stroke();
        }
        c.globalAlpha = 1;
      }
      if (far) {
        const mid = [(from[0] + to[0]) / 2, Math.min(from[1], to[1]) - Math.abs(from[0] - to[0]) * .22 - 24];
        c.strokeStyle = color; c.lineWidth = 2; c.setLineDash([8, 6]); c.lineDashOffset = -time / 30;
        c.beginPath(); c.moveTo(...from); c.quadraticCurveTo(...mid, ...to); c.stroke(); c.setLineDash([]);
        if (active) {
          const t = (age % 1300) / 1300, u = 1 - t;
          c.fillStyle = "#ffffff"; c.beginPath();
          c.arc(u * u * from[0] + 2 * u * t * mid[0] + t * t * to[0], u * u * from[1] + 2 * u * t * mid[1] + t * t * to[1], 4, 0, 7); c.fill();
        }
      }
    }
  }

  label(c, x, y, text, color) {
    c.font = "bold 11px Segoe UI, sans-serif"; c.textAlign = "center"; c.textBaseline = "middle";
    const width = c.measureText(text).width + 14;
    c.fillStyle = "#061120ee"; c.beginPath(); c.roundRect(x - width / 2, y - 9, width, 18, 9); c.fill();
    c.strokeStyle = color; c.lineWidth = 1; c.stroke();
    c.fillStyle = "#ffffff"; c.fillText(text, x, y + .5);
  }

  countryAt(x, y) {
    if (this.dirty && this.width) this.drawBase();   // i contorni devono corrispondere alla vista attuale
    this.ctx.setTransform(1, 0, 0, 1, 0, 0);
    return this.countries.find(c => c.path && this.ctx.isPointInPath(c.path, x, y));
  }

  // L'attaccante sotto il puntatore: prima il suo cerchio, poi il paese colorato.
  attackAt(x, y) {
    for (const attack of this.attacks.values()) {
      const source = this.byCode.get(attack.code);
      if (!source) continue;
      const [px, py] = this.xy(...source.p);
      if (Math.hypot(px - x, py - y) < 22) return attack;
    }
    const country = this.countryAt(x, y);
    return country ? this.attacks.get(country.c) : undefined;
  }

  point(e) {
    const box = this.canvas.getBoundingClientRect(), x = e.clientX - box.left, y = e.clientY - box.top;
    const country = this.countryAt(x, y);
    this.canvas.style.cursor = this.attackAt(x, y) ? "pointer" : "grab";
    this.tooltip.hidden = !country;
    if (!country) return;
    const attack = this.attacks.get(country.c);
    this.tooltip.textContent = attack ? `${country.n}: ${attack.events} eventi da ${attack.ips.length} indirizzi (clic per i dettagli)` : `${country.n}: nessun attacco rilevato`;
    this.tooltip.style.left = x + 14 + "px";
    this.tooltip.style.top = y + 14 + "px";
  }
}
