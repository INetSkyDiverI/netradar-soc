"use strict";
// Effetti registrati (Kenney, CC0: vedi sfx/LICENZA.txt); la sintesi WebAudio resta come riserva se mancano.
const Sound = (() => {
  // [frequenza, inizio, durata, volume, forma, frequenza finale]
  const n = (f, t, d, v = 0.5, type = "sine", to = 0) => ({ f, t, d, v, type, to });
  const LIBRARY = {
    power_on:   { name: "Accensione sistema", cat: "sistema", bus: "ui", notes: [n(55, 0, 0.9, .5, "sine", 220), n(440, .35, .5, .2, "triangle", 880)] },
    sensor_init:{ name: "Inizializzazione sensori", cat: "sistema", bus: "ui", notes: [n(660, 0, .07, .25, "square"), n(880, .11, .07, .25, "square"), n(1175, .22, .09, .25, "square")] },
    boot_done:  { name: "Avvio completato", cat: "sistema", bus: "ui", notes: [n(392, 0, .5, .3), n(523, .09, .5, .3), n(784, .18, .7, .25)] },
    intro:      { name: "Colonna dell'intro", cat: "sistema", bus: "ui", notes: [
      // apertura scura e salita
      n(41, 0, 4.6, .5, "sawtooth", 82), n(82, .2, 4.2, .28, "triangle", 123), n(123, 1.4, 3.1, .14, "sawtooth", 980),
      n(1320, 1.6, .09, .22, "triangle"), n(1760, 2.2, .09, .2, "triangle"), n(880, 2.9, .14, .26, "square"), n(880, 3.2, .14, .26, "square"),
      n(220, 3.5, 1.15, .3, "sawtooth", 2600), n(330, 3.7, .95, .2, "sawtooth", 3300),
      // primo impatto: il titolo (4,67 s)
      n(110, 4.67, 2.0, 1, "sine", 26), n(220, 4.67, .7, .55, "triangle", 45), n(2400, 4.67, .5, .14, "sawtooth", 120),
      n(147, 4.7, 2.2, .24, "sawtooth"), n(294, 4.72, 2.1, .2, "triangle"), n(440, 4.74, 2.1, .17), n(587, 4.76, 2.0, .15),
      n(196, 6.1, .9, .26, "sawtooth", 2200),
      // secondo impatto: la firma (7,0 s), accordo maggiore
      n(95, 7.0, 2.4, 1, "sine", 24), n(190, 7.0, .8, .55, "triangle", 40), n(1800, 7.0, .5, .12, "sawtooth", 100),
      n(196, 7.03, 3.0, .22, "sawtooth"), n(392, 7.05, 3.0, .2, "triangle"), n(494, 7.07, 2.9, .18), n(587, 7.09, 2.9, .17), n(784, 7.11, 2.8, .15),
      n(1568, 7.6, 1.6, .11), n(2093, 7.9, 1.5, .09), n(2637, 8.3, 1.4, .07)] },
    radar_on:   { name: "Attivazione radar", cat: "radar", bus: "radar", notes: [n(180, 0, .8, .4, "sine", 540), n(1080, .45, .5, .18)] },
    sweep:      { name: "Sonar di scansione", cat: "radar", bus: "radar", notes: [n(720, 0, 1.1, .22, "sine", 640)] },
    target_new: { name: "Nuovo bersaglio", cat: "radar", bus: "radar", notes: [n(1320, 0, .06, .3, "triangle"), n(1760, .09, .16, .25, "triangle")] },
    attack:     { name: "Attacco in corso (bip bip)", cat: "allarmi", bus: "alarm", priority: 6,
                  notes: [0, .15, .52, .67].map((t, i) => n(i % 2 ? 1760 : 1397, t, .12, .75, "sine")) },
    nmap:       { name: "Scansione Nmap", cat: "allarmi", bus: "alarm", priority: 3, notes: [0, 1, 2, 3, 4].map(i => n(700 + i * 160, i * .065, .05, .32, "square")).concat(n(1500, .36, .18, .2, "triangle")) },
    ssh:        { name: "SSH brute force", cat: "allarmi", bus: "alarm", priority: 4, notes: [n(415, 0, .16, .45, "triangle"), n(415, .24, .2, .45, "triangle"), n(208, 0, .45, .2)] },
    anomaly:    { name: "Nuova anomalia", cat: "allarmi", bus: "alarm", priority: 2, notes: [n(300, 0, .5, .25, "sawtooth", 470), n(452, .06, .5, .18, "sawtooth", 296)] },
    critical:   { name: "Minaccia critica", cat: "allarmi", bus: "alarm", priority: 5, notes: [0, 1, 2].flatMap(i => [n(880, i * .34, .15, .4, "square"), n(622, i * .34 + .16, .15, .4, "square")]) },
    wifi_open:  { name: "Nuova rete Wi-Fi aperta", cat: "wifi", bus: "alarm", priority: 1, notes: [n(784, 0, .12, .3), n(1047, .1, .22, .3)] },
    panel_open: { name: "Apertura pannello", cat: "interfaccia", bus: "ui", notes: [n(500, 0, .11, .18, "sine", 900)] },
    panel_close:{ name: "Chiusura pannello", cat: "interfaccia", bus: "ui", notes: [n(900, 0, .11, .18, "sine", 500)] },
    select:     { name: "Selezione bersaglio", cat: "interfaccia", bus: "ui", notes: [n(1480, 0, .045, .2, "triangle")] },
    confirm:    { name: "Conferma operazione", cat: "interfaccia", bus: "ui", notes: [n(660, 0, .06, .22), n(990, .07, .1, .22)] },
    error:      { name: "Errore di sistema", cat: "sistema", bus: "alarm", priority: 2, notes: [n(220, 0, .18, .35, "triangle"), n(165, .2, .28, .35, "triangle")] },
    shutdown:   { name: "Spegnimento", cat: "sistema", bus: "ui", notes: [n(660, 0, .8, .3, "sine", 55), n(330, .1, .7, .2, "triangle", 40)] },
  };

  // suono -> [campione, ritardo in s, volume, velocità]
  const SAMPLES = {
    power_on: [["forceField_000", 0, 0.5, 1]],
    sensor_init: [["select_002", 0, 0.5, 1], ["select_002", 0.13, 0.5, 1.12], ["select_002", 0.26, 0.5, 1.26]],
    boot_done: [["confirmation_002", 0, 0.7, 1]],
    intro: [["forceField_001", 0, 0.55, 0.7], ["computerNoise_000", 0.2, 0.12, 1], ["maximize_006", 1.6, 0.6, 0.8], ["select_002", 2.4, 0.4, 1], ["select_002", 3.0, 0.4, 1.19], ["lowFrequency_explosion_001", 4.0, 0.5, 1], ["confirmation_004", 6.2, 0.65, 1]],
    radar_on: [["maximize_006", 0, 0.6, 1]],
    sweep: [["glass_006", 0, 0.22, 0.7]],
    target_new: [["pluck_002", 0, 0.7, 1]],
    nmap: [["error_006", 0, 0.7, 1.15], ["error_006", 0.55, 0.55, 1.15]],
    ssh: [["error_005", 0, 0.75, 1], ["error_005", 0.55, 0.6, 0.85]],
    anomaly: [["question_001", 0, 0.7, 0.85]],
    critical: [["error_006", 0, 0.9, 1], ["error_006", 0.5, 0.9, 1], ["error_006", 1.0, 0.9, 1], ["lowFrequency_explosion_001", 0, 0.35, 1]],
    wifi_open: [["confirmation_001", 0, 0.6, 1]],
    panel_open: [["maximize_003", 0, 0.35, 1]],
    panel_close: [["minimize_003", 0, 0.35, 1]],
    select: [["click_001", 0, 0.6, 1]],
    confirm: [["confirmation_001", 0, 0.5, 1.1]],
    error: [["error_004", 0, 0.7, 1], ["error_004", 0.16, 0.7, 0.85]],
    shutdown: [["minimize_006", 0, 0.6, 0.8], ["forceField_002", 0.1, 0.3, 0.6]],
  };
  const files = {}, buffers = {};
  for (const clips of Object.values(SAMPLES))
    for (const [name] of clips) files[name] ||= fetch(`/sfx/${name}.ogg`).then(r => r.ok ? r.arrayBuffer() : null).catch(() => null);
  let ready = null;

  let ctx, master, limiter, reverb, buses = {};
  let settings = { profile: "soc", master: .7, radar: .35, alarm: .8, ui: .4, muted: false, cooldown_s: 6, disabled: [] };
  const last = {}, held = {};
  let alarmUntil = 0, alarmPriority = 0;

  function init() {
    if (ctx) return;
    ctx = new (window.AudioContext || window.webkitAudioContext)();
    limiter = ctx.createDynamicsCompressor();       // limitatore contro picchi e distorsioni
    limiter.threshold.value = -14; limiter.ratio.value = 14; limiter.attack.value = .003; limiter.release.value = .2;
    master = ctx.createGain();
    master.connect(limiter); limiter.connect(ctx.destination);
    for (const name of ["radar", "alarm", "ui"]) { buses[name] = ctx.createGain(); buses[name].connect(master); }
    const length = ctx.sampleRate * 1.6, impulse = ctx.createBuffer(2, length, ctx.sampleRate);
    for (let c = 0; c < 2; c++) {
      const data = impulse.getChannelData(c);
      for (let i = 0; i < length; i++) data[i] = (Math.random() * 2 - 1) * Math.pow(1 - i / length, 3);
    }
    reverb = ctx.createConvolver(); reverb.buffer = impulse;
    const wet = ctx.createGain(); wet.gain.value = .35; reverb.connect(wet); wet.connect(master);
    ready = Promise.all(Object.entries(files).map(async ([name, data]) => {
      try { const raw = await data; if (raw) buffers[name] = await ctx.decodeAudioData(raw); } catch { /* resta la sintesi */ }
    }));
    apply();
  }

  function apply() {
    if (!ctx) return;
    const t = ctx.currentTime, silent = settings.muted || settings.profile === "silent";
    master.gain.setTargetAtTime(silent ? 0 : settings.master, t, .08);
    for (const name in buses) buses[name].gain.setTargetAtTime(settings[name], t, .08);
  }

  function tone(note, bus, at, cinematic) {
    const osc = ctx.createOscillator(), gain = ctx.createGain(), filter = ctx.createBiquadFilter();
    const start = at + note.t, stretch = cinematic ? 1.35 : 1, duration = note.d * stretch;
    osc.type = note.type;
    osc.frequency.setValueAtTime(note.f, start);
    if (note.to) osc.frequency.exponentialRampToValueAtTime(note.to, start + duration);
    filter.type = "lowpass"; filter.frequency.value = 3200;
    gain.gain.setValueAtTime(0, start);
    gain.gain.linearRampToValueAtTime(note.v * .6, start + Math.min(.02, duration / 4));
    gain.gain.exponentialRampToValueAtTime(.0001, start + duration);
    osc.connect(filter); filter.connect(gain); gain.connect(buses[bus]);
    if (cinematic) gain.connect(reverb);
    osc.start(start); osc.stop(start + duration + .05);
  }

  function sample([name, delay, volume, rate], bus, at, cinematic) {
    const source = ctx.createBufferSource(), gain = ctx.createGain();
    source.buffer = buffers[name]; source.playbackRate.value = rate; gain.gain.value = volume;
    source.connect(gain); gain.connect(buses[bus]);
    if (cinematic) gain.connect(reverb);
    source.start(at + delay);
  }

  function emit(id) {
    const sound = LIBRARY[id], now = ctx.currentTime;
    const length = Math.max(...sound.notes.map(x => x.t + x.d));      // durata usata anche per la priorità
    if (sound.priority) {
      if (now < alarmUntil && sound.priority < alarmPriority) return false;   // prevale l'allarme più grave
      alarmUntil = now + length; alarmPriority = sound.priority;
      for (const name of ["radar", "ui"]) {
        buses[name].gain.setTargetAtTime(settings[name] * .25, now, .03);
        buses[name].gain.setTargetAtTime(settings[name], now + length, .25);
      }
    }
    const cinematic = settings.profile === "cinematic", clips = SAMPLES[id];
    ready.then(() => {
      const at = ctx.currentTime + .01;
      if (clips && clips.every(c => buffers[c[0]])) for (const clip of clips) sample(clip, sound.bus, at, cinematic);
      else for (const note of sound.notes) tone(note, sound.bus, at, cinematic);
    });
    return true;
  }

  // Di norma suonano solo intro, allarmi ed errori; gli altri effetti si riattivano dalle impostazioni.
  const EXTRA = new Set(["sensor_init", "boot_done", "power_on", "radar_on", "sweep", "target_new", "panel_open", "panel_close", "select", "confirm", "shutdown"]);
  let extras = localStorage.getItem("soundExtras") === "1";

  function play(id, { preview = false } = {}) {
    const sound = LIBRARY[id];
    if (!sound) return;
    init();
    if (ctx.state === "suspended") ctx.resume();
    if (preview) { alarmUntil = 0; if (settings.profile !== "silent" && !settings.muted) emit(id); return; }
    if (settings.muted || settings.profile === "silent" || settings.disabled.includes(sound.cat) || (!extras && EXTRA.has(id))) return;
    // Raggruppamento: eventi ripetuti entro la pausa producono un solo suono.
    const gap = id === "attack" ? 30000 : sound.priority ? settings.cooldown_s * 1000 : 90,   // bip bip al massimo ogni 30 s
          now = performance.now();
    if (last[id] && now - last[id] < gap) { held[id] = (held[id] || 0) + 1; return; }
    if (emit(id)) { last[id] = now; held[id] = 0; }
  }

  return {
    LIBRARY, play,
    get extras() { return extras; },
    set extras(on) { extras = on; localStorage.setItem("soundExtras", on ? "1" : "0"); },
    configure(next) { settings = { ...settings, ...next }; apply(); },
    get settings() { return settings; },
    unlock() { init(); if (ctx.state === "suspended") ctx.resume(); },
  };
})();
