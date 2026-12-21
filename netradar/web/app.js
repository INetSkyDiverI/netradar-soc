"use strict";
const token = location.hash.slice(1) || sessionStorage.getItem("token") || "";
sessionStorage.setItem("token", token);
history.replaceState(null, "", location.pathname);

const $ = id => document.getElementById(id);
// I dati arrivano dalla rete (nomi host, SSID, banner): sempre testo, mai HTML.
const esc = v => String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
// Riscrive un blocco solo se è cambiato: rifarlo ogni secondo lo fa sfarfallare (si vede soprattutto su Linux).
const setHTML = (el, html) => { if (el.lastHTML !== html) { el.lastHTML = html; el.innerHTML = html; } };
const when = ts => ts ? new Date(ts * 1000).toLocaleString("it-IT") : "-";
const clock = ts => ts ? new Date(ts * 1000).toLocaleTimeString("it-IT") : "-";
const SEVERITY_TEXT = { NORMAL: "Nessuna anomalia", INFORMATION: "Attività da conoscere, nessuna azione richiesta", LOW: "Indizio debole, da tenere d'occhio",
  MEDIUM: "Comportamento sospetto da verificare", HIGH: "Probabile attacco: intervenire", CRITICAL: "Compromissione o attacco grave in corso: agire subito" };
const badge = sev => `<span class="badge sev-${sev}" title="${SEVERITY_TEXT[sev]}">${SEVERITY_ICON[sev]} ${sev}</span>`;
const human = n => n >= 1e9 ? (n / 1e9).toFixed(1) + " G" : n >= 1e6 ? (n / 1e6).toFixed(1) + " M" : n >= 1e3 ? (n / 1e3).toFixed(1) + " k" : String(Math.round(n));
const CATEGORY_SOUND = { nmap: "nmap", ssh: "ssh", anomaly: "anomaly", dos: "anomaly" };

let state = null, seq = 0, page = "radar", publicMode = false, offline = 0, first = true, drawerId = "", rangeFilled = false;

async function api(path, body) {
  const options = { headers: { "X-Token": token } };
  if (body !== undefined) { options.method = "POST"; options.body = JSON.stringify(body); options.headers["Content-Type"] = "application/json"; }
  const response = await fetch(path, options);
  if (response.status === 401 && !["127.0.0.1", "localhost"].includes(location.hostname)) location.replace("/login");
  const data = await response.json();
  if (!response.ok || data.error) throw new Error(data.error || response.statusText);
  return data;
}

// Tutti i messaggi compaiono in una finestra al centro; quelli che arrivano insieme si accodano nella stessa.
const messages = [];
let messageTimer = 0;
function toast(html, severity, onClick) {
  messages.unshift({ html, severity, onClick });
  messages.length = Math.min(messages.length, 5);
  showMessages();
}
function showMessages() {
  const box = $("msg");
  const rank = m => SEVERITY_ORDER.indexOf(m.severity);
  messages.sort((a, b) => rank(b) - rank(a));          // prima i più gravi
  const top = messages[0];
  const title = rank(top) >= 4 ? "Allarme" : rank(top) >= 2 ? "Attenzione" : "Informazione";
  box.className = "sev-" + (top.severity || "INFORMATION");
  const alarm = messages.some(m => m.onClick);
  box.innerHTML = `<div class="msghead"><div class="msgicon">${rank(top) >= 2 ? "⚠" : "ℹ"}</div>
      <div><h2>${title}</h2><p>${messages.length > 1 ? messages.length + " messaggi" : "NetRADAR SOC"}</p></div></div>
    <ul>${messages.map((m, i) => `<li class="sev-${m.severity || "INFORMATION"}"><div>${m.html}</div>${m.onClick ? `<button data-open="${i}">Dettagli</button>` : ""}</li>`).join("")}</ul>
    <div class="msgfoot">${alarm ? "<button data-tune>Meno avvisi…</button>" : ""}<button class="primary" data-close autofocus>${alarm ? "Chiudi" : "Ho capito"}</button></div>`;
  if (!box.open) box.showModal();
  clearTimeout(messageTimer);
  if (rank(top) < 2) messageTimer = setTimeout(() => box.close(), 4000);   // le sole informazioni si chiudono da sole
}
$("msg").addEventListener("click", e => {
  const open = e.target.closest("[data-open]");
  if (open) { const m = messages[open.dataset.open]; $("msg").close(); m.onClick(); }
  else if (e.target.closest("[data-tune]")) { $("msg").close(); showPage("settings"); }
  else if (e.target.closest("[data-close]") || e.target === $("msg")) $("msg").close();
});
$("msg").addEventListener("close", () => { messages.length = 0; clearTimeout(messageTimer); });
// Conferma al centro dello schermo (al posto di quella del browser).
function ask(question, yes) {
  const box = $("ask");
  box.innerHTML = `<div class="msgicon">?</div><h2>Conferma</h2><p>${esc(question)}</p>
    <form method="dialog"><button value="no" autofocus>Annulla</button><button value="yes" class="primary">${esc(yes)}</button></form>`;
  box.returnValue = "";
  box.showModal();
  return new Promise(done => box.addEventListener("close", () => done(box.returnValue === "yes"), { once: true }));
}
const fail = error => { toast(esc(error.message || error), "HIGH"); Sound.play("error"); };

/* ---------------------------------------------------------------- radar */
const radar = new Radar($("radar"), {
  onSelect: contact => { renderSelected(contact); if (contact) Sound.play("select"); },
  onHover: (contact, x, y) => {
    const tip = $("tooltip");
    if (!contact) { tip.hidden = true; return; }
    const h = contact.host, lines = [contact.label, contact.ip, contact.type];
    if (h) lines.push(h.latency < 0 ? "latenza non misurata" : `latenza ${h.latency} ms`);
    if (contact.wifi) lines.push(`${contact.wifi.rssi} dBm · canale ${contact.wifi.channel} · posizione non nota`);
    if (contact.events.length) lines.push(`${contact.events.length} eventi, gravità massima ${contact.severity}`);
    tip.textContent = lines.join("\n");
    tip.hidden = false;
    tip.style.left = Math.min(x + 16, innerWidth - 300) + "px";
    tip.style.top = Math.min(y + 16, innerHeight - 140) + "px";
  },
  onSweep: () => { if (page === "radar" && state) Sound.play("sweep"); },
  onMove: positions => saveSettings({ positions }),
});

let legendKey = "";
function drawLegend(counts) {
  const key = JSON.stringify(counts);
  if (key === legendKey) return;
  legendKey = key;
  $("legend").replaceChildren(...Object.entries(counts).map(([type, count]) => {
    const row = document.createElement("span"), icon = document.createElement("canvas"), ratio = devicePixelRatio || 1;
    icon.width = icon.height = 22 * ratio;
    const c = icon.getContext("2d");
    c.scale(ratio, ratio);
    Radar.icon(c, type, 11, 11, .85, TYPE_COLOR[type]);
    row.style.color = TYPE_COLOR[type];
    row.append(icon, `${type === "Linux/Unix" ? "Linux" : type} × ${count}`);
    return row;
  }));
}

function renderSelected(contact) {
  const box = $("selected");
  if (!contact) { box.className = "muted"; box.textContent = "Seleziona un contatto sul radar."; return; }
  box.className = "";
  const h = contact.host, w = contact.wifi;
  let rows = [["Indirizzo", contact.ip], ["Tipo", contact.type]];
  if (h) rows = rows.concat([["Nome", h.name || "-"], ["MAC", h.mac || "-"], ["Produttore", h.vendor || "-"],
    ["Latenza", h.latency < 0 ? "non misurata" : h.latency + " ms"], ["Porte aperte", h.ports.join(" ") || "nessuna rilevata"],
    ["Riconoscimento", `${h.confidence}% · ${h.evidence}`]]);
  if (w) rows = rows.concat([["SSID", w.ssid], ["Segnale", `${w.rssi} dBm (${w.quality}%)`], ["Canale", `${w.channel} · ${w.band}`], ["Sicurezza", w.security]]);
  box.innerHTML = "<dl class='kv'>" + rows.map(r => `<div class="row"><span class="muted">${esc(r[0])}</span><span>${esc(r[1])}</span></div>`).join("") + "</dl>"
    + (contact.events.length ? "<ul class='feed'>" + contact.events.slice(0, 12).map(feedItem).join("") + "</ul>" : "<p class='muted'>Nessun evento per questo bersaglio.</p>");
}

const feedItem = e => `<li class="sev-${e.severity}" data-event="${esc(e.id)}">${badge(e.severity)} <b>${esc(e.name)}</b>
  <small>${clock(e.last_seen)} · ${esc(e.src || "più sorgenti")} → ${esc(e.dst || "rete")} · rischio ${e.risk}</small></li>`;

/* ---------------------------------------------------------------- scheda evento */
// Spiegazione in parole semplici: chi, cosa sta succedendo, cosa fare.
const PLAIN = {
  nmap: ["sta provando molte \"porte\" (i punti di ingresso dei programmi) per scoprire quali sono aperte. Da sola non è un'intrusione, ma di solito è il primo passo.",
    ["Riconosci il dispositivo e l'hai avviata tu? Non devi fare nulla.", "Se è un apparecchio di casa (TV, telecamera, stampante) che non dovrebbe farlo: riavvialo e aggiorna il firmware.", "Se continua, scollegalo o mettilo sulla rete ospiti del router.", "Tieni attivo il firewall e chiudi le condivisioni che non usi."]],
  ssh: ["sta tentando di entrare con SSH, l'accesso da remoto a riga di comando.",
    ["Se non sei tu, blocca l'indirizzo nel firewall.", "Usa chiavi SSH al posto della password, oppure spegni SSH se non serve.", "Controlla nel log degli accessi che nessun tentativo sia riuscito."]],
  dos: ["sta inviando una quantità anomala di pacchetti, che può rallentare o bloccare la rete.",
    ["Scollega il dispositivo se è in casa.", "Riavvia il router; se l'origine è Internet, contatta il tuo operatore."]],
  anomaly: ["si sta comportando in modo diverso dal solito. Può essere un aggiornamento o un programma nuovo.",
    ["Controlla cosa stava facendo il dispositivo a quell'ora.", "Se non trovi spiegazione, aggiornalo e fai un controllo antivirus."]],
};
// Comandi da usare sul computer dove gira NetRADAR, secondo il suo sistema operativo.
function osAdvice(e) {
  const { family, distro } = state.system;
  const title = { windows: "Windows", macos: "macOS", linux: "Linux" + (distro ? ` (${distro})` : "") }[family];
  const own = state.network.adapters.some(a => a.ip === e.src) || e.src === "127.0.0.1" || e.src === "::1";
  const router = state.network.adapters.some(a => a.gateway === e.src);
  const ip = /^[0-9a-fA-F.:]+$/.test(e.src || "") && !own && !router ? e.src : "";    // nei comandi entra solo un indirizzo vero
  const steps = [], add = (what, ...commands) => steps.push([what, commands]);
  const pick = (windows, linux, macos) => ({ windows, linux, macos })[family];
  const slack = distro === "slackware", sshName = ["debian", "ubuntu", "raspbian", "linuxmint"].includes(distro) ? "ssh" : "sshd";

  if (ip && ["nmap", "ssh", "dos"].includes(e.category)) {
    const v6 = ip.includes(":");
    if (family === "windows") add("Blocca l'indirizzo nel firewall",
      `New-NetFirewallRule -DisplayName "NetRADAR ${ip}" -Direction Inbound -RemoteAddress ${ip} -Action Block`,
      `# per togliere il blocco: Remove-NetFirewallRule -DisplayName "NetRADAR ${ip}"`);
    else if (family === "linux") add("Blocca l'indirizzo nel firewall (fino al riavvio)",
      `sudo ${v6 ? "ip6tables" : "iptables"} -I INPUT -s ${ip} -j DROP`,
      `# per togliere il blocco: sudo ${v6 ? "ip6tables" : "iptables"} -D INPUT -s ${ip} -j DROP`);
    else add("Blocca l'indirizzo nel firewall", `echo "block drop from ${ip} to any" | sudo tee -a /etc/pf.conf`,
      "sudo pfctl -f /etc/pf.conf -e", "# per togliere il blocco: cancella la riga da /etc/pf.conf e ripeti il secondo comando");
  }
  if (e.category === "nmap" || e.category === "dos") add("Controlla quali porte sono aperte e chiudi quelle che non servono",
    pick("Get-NetTCPConnection -State Listen | Sort-Object LocalPort", "sudo ss -tulpn", "sudo lsof -nP -iTCP -sTCP:LISTEN"));
  if (e.category === "nmap") add("Verifica che il firewall sia acceso",
    pick("Get-NetFirewallProfile | Select-Object Name, Enabled", "sudo iptables -L -n", "/usr/libexec/ApplicationFirewall/socketfilterfw --getglobalstate"));
  if (e.category === "dos" && e.kind === "dos.syn" && family === "linux") add("Attiva i SYN cookies", "sudo sysctl -w net.ipv4.tcp_syncookies=1");
  if (e.category === "ssh") {
    add("Controlla se qualcuno è riuscito a entrare", pick("Get-WinEvent -LogName OpenSSH/Operational -MaxEvents 50",
      slack ? "sudo grep sshd /var/log/messages | tail -50" : "sudo journalctl -t sshd -t sshd-session -n 50",
      "log show --last 1h --predicate 'process BEGINSWITH \"sshd\"'"));
    if (family === "windows") add("Se SSH non ti serve, spegnilo", "Stop-Service sshd; Set-Service sshd -StartupType Disabled");
    else if (family === "macos") add("Se SSH non ti serve, spegnilo", "sudo systemsetup -setremotelogin off");
    else add("Se SSH non ti serve, spegnilo", slack ? "sudo /etc/rc.d/rc.sshd stop && sudo chmod -x /etc/rc.d/rc.sshd" : `sudo systemctl disable --now ${sshName}`);
  }
  if (e.kind.startsWith("arp.")) add("Controlla quale MAC ha ora il router", pick("arp -a", "ip neigh", "arp -a"));
  else if (e.category === "anomaly" && (own || !e.src)) {
    add("Guarda quali programmi sono collegati a Internet",
      pick("Get-NetTCPConnection -State Established | Select-Object RemoteAddress, RemotePort, @{n='Programma';e={(Get-Process -Id $_.OwningProcess).Name}}",
        "sudo ss -tunp", "sudo lsof -nP -i"));
    if (family === "windows") add("Fai un controllo antivirus", "Start-MpScan -ScanType QuickScan");
  }
  const where = { windows: "Apri PowerShell come amministratore e incolla:", linux: "Apri un terminale e incolla:", macos: "Apri il Terminale e incolla:" }[family];
  const note = own ? "<p class='muted'>L'attività parte da questo computer: non c'è nessun indirizzo da bloccare.</p>"
    : router ? "<p class='muted'>L'indirizzo è il tuo router: non bloccarlo, resteresti senza rete.</p>"
    : e.category === "anomaly" && e.src && !e.kind.startsWith("arp.") ? "<p class='muted'>Il comportamento sospetto è di un altro dispositivo: i controlli vanno fatti su quello.</p>" : "";
  if (!steps.length && !note) return "";
  return `<h3>Comandi per ${esc(title)}</h3>${note}${steps.length ? `<p class="muted">${where}</p>` : ""}`
    + steps.map(([what, commands]) => `<p>${esc(what)}</p><pre class="cmd">${esc(commands.join("\n"))}</pre>`).join("");
}
function plainText(e) {
  const [what, todo] = PLAIN[e.category] || PLAIN.anomaly;
  const name = ip => {
    const host = state.hosts.find(h => h.ip === ip);
    return host ? `${host.type || "Dispositivo"}${host.vendor ? " " + host.vendor : ""} (${ip})` : ip || "un dispositivo non identificato";
  };
  return `<h3>In parole semplici</h3><p><b>${esc(name(e.src))}</b> ${what}</p>
    <p>Verso: ${esc(e.dst ? name(e.dst) : "più dispositivi")}. Dalle ${clock(e.first_seen)} alle ${clock(e.last_seen)}.
    ${e.certainty === "certa" ? "Il riconoscimento è certo." : "È una stima: potrebbe essere traffico normale."}</p>
    <h3>Cosa fare</h3><ul>${todo.map(t => `<li>${t}</li>`).join("")}</ul>${osAdvice(e)}`;
}

async function openEvent(id) {
  try {
    const e = await api("/api/event?id=" + encodeURIComponent(id));
    const drawer = $("drawer"), wasHidden = drawer.hidden;
    drawerId = id;
    const rows = [["Classificazione", `${e.kind} · ${e.category}`], ["Attendibilità", e.certainty + " (euristica)"], ["Rischio", `${e.risk} / 100`],
      ["Sorgente", `${e.src || "-"}${e.sport ? " : " + e.sport : ""}`], ["Destinazione", `${e.dst || "-"}${e.dport ? " : " + e.dport : ""}`],
      ["Protocollo", e.proto || "-"], ["Primo rilevamento", when(e.first_seen)], ["Ultimo", when(e.last_seen)], ["Pacchetti / tentativi", e.packets],
      ["Rilevazioni", e.count], ["Frequenza 24 h", `${e.frequency} episodi dalla stessa sorgente`], ["Origine dati", e.source === "live" ? "cattura dal vivo" : e.source]];
    drawer.innerHTML = `<div class="drawer-head">${badge(e.severity)}<span class="grow"></span><button data-act="close" title="Chiudi">✕</button></div>
      <h2>${esc(e.name)}</h2><p>${esc(e.reason)}</p>
      ${plainText(e)}
      <dl>${rows.map(r => `<dt>${esc(r[0])}</dt><dd>${esc(r[1])}</dd>`).join("")}</dl>
      <h3>Prove tecniche</h3><ul>${e.evidence.map(x => `<li>${esc(x)}</li>`).join("")}</ul>
      ${e.ports.length ? `<p class="muted">Porte: ${esc(e.ports.slice(0, 80).join(" "))}${e.ports.length > 80 ? " …" : ""}</p>` : ""}
      <h3>Contromisure</h3><p>${esc(e.mitigation)}</p>
      <h3>Timeline</h3><ul>${e.history.map(h => `<li>${when(h.ts)} · rischio ${h.risk} · ${h.packets} pacchetti</li>`).join("")}</ul>
      <h3>Eventi correlati</h3><ul>${e.correlated.map(o => `<li><a href="#" data-event="${esc(o.id)}">${esc(o.name)}</a> · ${clock(o.last_seen)} · rischio ${o.risk}</li>`).join("") || "<li class='muted'>nessuno</li>"}</ul>
      <h3>Note</h3><ul>${e.notes.map(n => `<li>${when(n.ts)} — ${esc(n.text)}</li>`).join("")}</ul>
      <textarea id="noteText" maxlength="2000" placeholder="Aggiungi una nota"></textarea>
      <div class="drawer-actions"><button data-act="note" class="primary">Salva nota</button>
        <button data-act="false" data-value="${e.false_positive ? 0 : 1}">${e.false_positive ? "Annulla falso positivo" : "Segna falso positivo"}</button>
        <button data-act="export" data-format="csv">Esporta CSV</button><button data-act="export" data-format="json">Esporta JSON</button></div>`;
    drawer.hidden = false;
    if (wasHidden) Sound.play("panel_open");
  } catch (error) { fail(error); }
}

function closeDrawer() { if (!$("drawer").hidden) { $("drawer").hidden = true; Sound.play("panel_close"); } }

async function download(what, format, id = "") {
  try {
    const response = await fetch(`/api/export?what=${what}&format=${format}&id=${encodeURIComponent(id)}`, { headers: { "X-Token": token } });
    if (!response.ok) throw new Error("Esportazione non riuscita");
    const link = document.createElement("a");
    link.href = URL.createObjectURL(await response.blob());
    link.download = response.headers.get("X-Filename");
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 5000);
    toast("Esportato in Download: " + esc(link.download)); Sound.play("confirm");
  } catch (error) { fail(error); }
}

/* ---------------------------------------------------------------- pagine */
async function renderEvents() {
  const range = Number($("fTime").value);
  const query = new URLSearchParams({ search: $("fSearch").value, category: $("fCategory").value, severity: $("fSeverity").value,
    since: range ? Date.now() / 1000 - range : 0, false: $("fFalse").checked ? 1 : 0 });
  const rows = await api("/api/events?" + query);
  $("eventTable").innerHTML = "<thead><tr><th>Ora</th><th>Gravità</th><th>Rischio</th><th>Minaccia</th><th>Sorgente</th><th>Destinazione</th><th>Attendibilità</th><th>Origine</th></tr></thead><tbody>"
    + (rows.map(e => `<tr data-id="${esc(e.id)}" class="${e.false_positive ? "false" : ""}"><td>${when(e.last_seen)}</td><td>${badge(e.severity)}</td><td>${e.risk}</td><td>${esc(e.name)}</td>
      <td class="mono">${esc(e.src)}</td><td class="mono">${esc(e.dst)}${e.dport ? ":" + e.dport : ""}</td><td>${e.certainty}</td><td>${esc(e.source)}</td></tr>`).join("")
      || "<tr><td colspan='8' class='muted'>Nessun evento con questi filtri.</td></tr>") + "</tbody>";
}

function renderHosts() {
  $("hostTable").innerHTML = "<thead><tr><th>IP</th><th>Nome</th><th>Tipo</th><th>Produttore</th><th>MAC</th><th>Porte</th><th>Latenza</th><th>Riconoscimento</th></tr></thead><tbody>"
    + (state.hosts.map(h => `<tr data-ip="${esc(h.ip)}"><td class="mono">${esc(h.ip)}</td><td>${esc(h.name)}</td><td style="color:${TYPE_COLOR[h.type]}">${esc(h.type)}</td><td>${esc(h.vendor)}</td>
      <td class="mono">${esc(h.mac)}</td><td>${h.ports.join(" ")}</td><td>${h.latency < 0 ? "-" : h.latency + " ms"}</td><td class="muted">${h.confidence}% · ${esc(h.evidence)}</td></tr>`).join("")
      || "<tr><td colspan='8' class='muted'>Avvia la scansione dal Radar per trovare i dispositivi.</td></tr>") + "</tbody>";
}

const COMPUTERS = ["Windows", "Linux/Unix", "Apple"];
let pcKey = "";
function renderPcs() {
  const d = state.discovery, all = $("pcAll").checked;
  $("pcStatus").textContent = d.running ? d.status : "";
  $("pcScan").disabled = d.running || d.busy;
  $("pcStop").disabled = !d.running;
  const list = state.hosts.filter(h => all || h.self || COMPUTERS.includes(h.type));
  const key = JSON.stringify([all, d.running, list.map(h => [h.ip, h.name, h.type, h.mac, h.ports, h.latency])]);
  if (key !== pcKey) {                       // si ridisegna solo se cambia qualcosa
    pcKey = key;
    $("pcGrid").replaceChildren(...list.map(h => {
      const card = document.createElement("button"), os = h.type === "Linux/Unix" ? "Linux" : h.type;
      card.className = "pc"; card.dataset.ip = h.ip; card.style.setProperty("--os", TYPE_COLOR[h.type] || "#8aa0b5");
      card.innerHTML = `<canvas></canvas><span><span class="os">${esc(os)}${h.self ? " · questo PC" : ""}</span><b>${esc(h.name || h.ip)}</b>
        <small>${esc(h.ip)}${h.mac ? " · " + esc(h.mac) : ""}</small><small>${esc(h.vendor || "")}${h.latency >= 0 ? " · " + h.latency + " ms" : ""}</small>
        <small>${h.ports.length ? "porte " + h.ports.join(", ") : "nessuna porta aperta rilevata"}</small></span>`;
      const icon = card.querySelector("canvas"), ratio = devicePixelRatio || 1;
      icon.width = icon.height = 64 * ratio;
      const c = icon.getContext("2d");
      c.scale(ratio, ratio);
      Radar.icon(c, h.type, 32, 32, 1.9, TYPE_COLOR[h.type] || "#8aa0b5");
      return card;
    }));
    if (!list.length) $("pcGrid").innerHTML = `<p class="muted">${d.running ? "Ricerca in corso…" : "Premi “Cerca PC sulla rete” per trovare i computer collegati."}</p>`;
  }
  const names = Object.fromEntries(state.hosts.map(h => [h.ip, h.name || h.type]));
  $("peerTable").innerHTML = "<thead><tr><th>Computer</th><th>Nome</th><th>Entra nei nostri servizi (porte)</th><th>Usiamo i suoi servizi (porte)</th><th>Connessioni</th></tr></thead><tbody>"
    + (state.peers.map(p => `<tr><td class="mono">${esc(p.ip)}</td><td>${esc(names[p.ip] || "-")}</td><td>${p.incoming.join(", ") || "-"}</td><td>${p.outgoing.join(", ") || "-"}</td><td>${p.count}</td></tr>`).join("")
      || "<tr><td colspan='5' class='muted'>Nessun altro computer della rete è collegato a questo PC.</td></tr>") + "</tbody>";
}

const worldMap = new WorldMap($("worldmap"), $("mapTip"), (attack, name) => openIp(attack.ips[0].ip, { attack, country: name }).catch(fail));

// Scheda di un indirizzo: chi è, cosa ha fatto, cosa fare. "origin" c'è quando si arriva da un paese sulla mappa.
let ipOrigin = null;
async function openIp(ip, origin = null) {
  ipOrigin = origin;
  const since = Date.now() / 1000 - Number($("mapHours").value) * 3600;
  const events = (await api(`/api/events?search=${encodeURIComponent(ip)}&since=${since}&false=0`))
    .filter(e => e.src === ip && e.source === "live").sort((a, b) => b.last_seen - a.last_seen);
  const unique = list => [...new Set(list.filter(Boolean))];
  const order = e => SEVERITY_ORDER.indexOf(e.severity);
  const worst = events.reduce((a, e) => order(e) > order(a) ? e : a, events[0]);
  const attack = events.some(e => e.category !== "nmap");              // rosso: attacco; giallo: sola scansione
  const host = state.hosts.find(h => h.ip === ip);
  const own = state.network.adapters.some(a => a.ip === ip) || ip === "127.0.0.1" || ip === "::1";
  const local = own || host || /^(10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.|169\.254\.|fe80:|fd)/.test(ip);
  const type = own ? "Questo PC" : host?.type || (local ? "Dispositivo di rete" : "Sorgente da Internet");
  const where = own ? "Questo computer" : local ? "Nella tua rete locale" : origin?.country || "Internet";
  const risk = events.length ? Math.max(...events.map(e => e.risk)) : 0;
  const [what, todo] = PLAIN[worst?.category] || PLAIN.nmap;
  const ports = unique(events.flatMap(e => e.ports)).sort((a, b) => a - b), targets = unique(events.map(e => e.dst));
  const stat = (label, value) => `<div><span>${label}</span><b>${value}</b></div>`;
  const chips = (list, max) => list.length ? list.slice(0, max).map(v => `<i>${esc(v)}</i>`).join("") + (list.length > max ? `<i class="more">+${list.length - max}</i>` : "") : "<span class='muted'>-</span>";
  const icon = own ? "pcs" : GLYPHS[host?.type] ? host.type : local ? "Sconosciuto" : "Sorgente esterna";
  const box = $("attacker");
  box.className = attack ? "attack" : "scan";
  box.innerHTML = `<header>
      <div class="ip-icon">${iconSvg(icon)}</div>
      <div class="ip-title"><span class="kind ${attack ? "attack" : "scan"}">${attack ? "ATTACCO" : "SCANSIONE"}</span>
        <h2 class="${ip.length > 20 ? "long" : ""}">${esc(ip)}</h2>
        <p>${esc([type, host?.vendor, host?.name].filter(Boolean).join(" · "))}</p>
        <p class="where">📍 ${esc(where)}</p></div>
      <div class="ip-risk" style="--p:${risk}"><b>${risk}</b><span>rischio</span></div>
      <button data-close title="Chiudi (Esc)">✕</button></header>
    <div class="ip-body">
    ${origin && origin.attack.ips.length > 1 ? `<nav>${origin.attack.ips.slice(0, 20).map(x => `<button data-ip-tab="${esc(x.ip)}" class="${x.ip === ip ? "on" : ""}">${esc(x.ip)}</button>`).join("")}</nav>` : ""}
    ${!local ? `<p class="muted">Il paese è quello di registrazione dell'indirizzo: con VPN, proxy o computer compromessi non è la vera origine.</p>` : ""}
    ${events.length ? `<div class="ip-stats">${stat("Eventi", events.length)}${stat("Pacchetti", human(events.reduce((n, e) => n + e.packets, 0)))}
        ${stat("Primo rilevamento", when(Math.min(...events.map(e => e.first_seen))))}${stat("Ultima attività", when(events[0].last_seen))}</div>
      <div class="ip-cards"><article><h3>Cosa sta succedendo</h3><p>Questo indirizzo ${what}</p>
          <p class="muted">${worst.certainty === "certa" ? "Il riconoscimento è certo." : "È una stima: potrebbe essere traffico normale."}</p></article>
        <article><h3>Cosa fare</h3><ol>${todo.map(t => `<li>${t}</li>`).join("")}</ol></article></div>
      ${osAdvice(worst)}
      <h3>Bersagli</h3><div class="ip-chips">${chips(targets, 12)}</div>
      <h3>Porte toccate (${ports.length})</h3><div class="ip-chips">${chips(ports, 48)}</div>
      <h3>Cronologia</h3>${events.slice(0, 30).map((e, i) => `<details class="${e.category === "nmap" ? "scan" : "attack"}" ${i ? "" : "open"}>
          <summary>${badge(e.severity)} <b>${esc(e.name)}</b><time>${when(e.last_seen)}</time></summary>
          <p>${esc(e.reason)}</p><ul>${e.evidence.map(x => `<li>${esc(x)}</li>`).join("")}</ul>
          <p class="muted">Verso ${esc(e.dst || "più destinazioni")}${e.dport ? ", porta " + e.dport : ""} · ${esc(e.proto || "-")} · ${e.packets} pacchetti · rischio ${e.risk}</p>
          <button data-event="${esc(e.id)}">Scheda completa, note e cronologia</button></details>`).join("")}`
      : "<p class='muted'>Nessun evento da questo indirizzo nel periodo scelto.</p>"}
    </div>`;
  if (!box.open) box.showModal();
  box.scrollTop = 0;
}
// si chiude col pulsante, cliccando fuori, con Esc, o passando alla scheda completa
$("attacker").addEventListener("click", e => {
  const tab = e.target.closest("[data-ip-tab]");
  if (tab) openIp(tab.dataset.ipTab, ipOrigin).catch(fail);
  else if (e.target === $("attacker") || e.target.closest("[data-close], [data-event]")) $("attacker").close();
});
let mapAt = 0, mapKey = "";
async function renderMap(force) {
  if (force !== true && Date.now() - mapAt < 900) return;
  mapAt = Date.now();
  await worldMap.load();
  const data = await api("/api/attackmap?hours=" + $("mapHours").value);
  if (!$("mapHome").options.length) {
    const sorted = [...worldMap.byCode.values()].sort((a, b) => a.n.localeCompare(b.n, "it"));
    $("mapHome").replaceChildren(...sorted.map(c => new Option(c.n, c.c)));
  }
  if (document.activeElement !== $("mapHome")) $("mapHome").value = data.home;
  $("mapPickClear").hidden = !data.home_pos;
  const key = JSON.stringify({ ...data, now: 0 });
  if (key === mapKey) return;
  mapKey = key;
  worldMap.update(data);
  // Giallo = scansione, rosso = attacco: prima gli attacchi, poi i più recenti.
  const scan = s => s.category === "nmap";
  const sorted = [...data.scans].sort((a, b) => scan(a) - scan(b) || b.last_seen - a.last_seen);
  const tag = s => `<span class="kind ${scan(s) ? "scan" : "attack"}">${scan(s) ? "SCANSIONE" : "ATTACCO"}</span>`;
  const card = s => `<li class="${scan(s) ? "scan" : "attack"}" data-event="${esc(s.id)}">${tag(s)}<b>${esc(s.name)}</b><time>${clock(s.last_seen)}</time>
    <span class="route"><em>Da</em> ${esc(s.src || "più sorgenti")}${s.own ? " (questo PC)" : ""} <em>a</em> ${esc(s.dst || "rete")}</span></li>`;
  $("mapScans").innerHTML = sorted.length ? sorted.map(card).join("") : "<li class='muted'>Nessuna scansione o attacco rilevato nel periodo.</li>";
  liveEvents = sorted; liveCard = card;
  renderLive();
  const name = code => worldMap.byCode.get(code)?.n || code;
  $("mapSummary").textContent = (data.countries.length ? `Attacchi da Internet: ${data.countries.length} paesi.` : "Nessun attacco da Internet rilevato nel periodo scelto.")
    + (data.local ? ` Eventi con sorgente nella rete locale (senza paese): ${data.local}.` : "") + (data.unknown ? ` Sorgenti di paese sconosciuto: ${data.unknown}.` : "");
  $("mapTable").innerHTML = data.countries.length ? "<thead><tr><th>Paese</th><th>Indirizzo</th><th>Gravità</th><th>Tipo</th><th>Eventi</th><th>Ultima volta</th></tr></thead><tbody>"
    + data.countries.flatMap(c => c.ips.map(ip => `<tr><td>${esc(name(c.code))}</td><td class="mono">${esc(ip.ip)}</td><td>${badge(ip.severity)}</td>
      <td>${esc(ip.names.join(", "))}</td><td>${ip.events}</td><td>${clock(ip.last_seen)}</td></tr>`)).join("") + "</tbody>" : "";
}
// Riquadro sopra la mappa: ogni voce si può chiudere, tutto il riquadro si può ridurre a una barra.
let liveEvents = [], liveCard = null, liveSmall = localStorage.getItem("mapLiveSmall") === "1";
const closed = new Map();               // id -> ultima attività vista: ricompare se riparte dopo un minuto di pausa
function renderLive() {
  const shown = liveEvents.filter(e => {
    if (!closed.has(e.id) || e.last_seen - closed.get(e.id) > 60) { closed.delete(e.id); return true; }
    closed.set(e.id, e.last_seen);
    return false;
  });
  const attacks = shown.filter(e => e.category !== "nmap").length;
  $("mapLive").innerHTML = shown.length ? `<li class="bar-live"><span><i class="dot scan"></i>${shown.length - attacks} scansioni <i class="dot attack"></i>${attacks} attacchi</span>
      <button data-live="min" title="${liveSmall ? "Espandi" : "Riduci"}">${liveSmall ? "▢" : "—"}</button></li>`
    + (liveSmall ? "" : shown.slice(0, 4).map(e => liveCard(e).replace("</li>", `<button data-live="close" title="Chiudi">✕</button></li>`)).join("")
      + (shown.length > 4 ? `<li class="more">e altri ${shown.length - 4} nell'elenco sotto</li>` : "")) : "";
}
$("mapLive").addEventListener("click", e => {
  const button = e.target.closest("[data-live]");
  if (!button) return showSource(e);
  e.stopPropagation();
  if (button.dataset.live === "min") { liveSmall = !liveSmall; localStorage.setItem("mapLiveSmall", liveSmall ? "1" : "0"); }
  else {
    const id = button.closest("[data-event]").dataset.event;
    closed.set(id, liveEvents.find(x => x.id === id)?.last_seen || 0);
  }
  renderLive();
});

function showSource(e) {
  const item = e.target.closest("[data-event]"), source = item && liveEvents.find(x => x.id === item.dataset.event)?.src;
  if (!source) return;                       // senza sorgente unica resta la scheda dell'evento
  e.stopPropagation();
  openIp(source).catch(fail);
}
$("mapScans").addEventListener("click", showSource);

$("mapHours").onchange = () => renderMap(true).catch(fail);
$("mapFollow").onchange = () => { worldMap.follow = $("mapFollow").checked; worldMap.holdUntil = 0; };
$("mapIn").onclick = () => { worldMap.hold(); worldMap.zoomBy(1.6); };
$("mapOut").onclick = () => { worldMap.hold(); worldMap.zoomBy(1 / 1.6); };
$("mapReset").onclick = () => { worldMap.hold(); worldMap.reset(); };
// Solo la mappa a tutto schermo: si mostra il riquadro della mappa, con i suoi comandi.
$("mapFull").onclick = () => (document.fullscreenElement ? document.exitFullscreen() : $("worldmap").parentElement.requestFullscreen()).catch(fail);
document.addEventListener("fullscreenchange", () => {
  const full = document.fullscreenElement === $("worldmap").parentElement;
  $("mapFull").textContent = full ? "✕" : "⛶";
  worldMap.reset();
});
const saveHome = changes => api("/api/settings", changes).then(() => renderMap(true)).catch(fail);
$("mapHome").onchange = () => saveHome({ home: $("mapHome").value, home_pos: null });
$("mapPickClear").onclick = () => saveHome({ home_pos: null });
// Posizione precisa: rilevata dal sistema (solo quando si preme il pulsante) o scritta a mano.
async function setHome(lon, lat, accuracy = null) {
  await worldMap.load();
  const code = worldMap.countryAt(...worldMap.xy(lon, lat))?.c;
  await saveHome({ home_pos: [lon, lat], home_acc: accuracy, ...(code ? { home: code } : {}) });
  worldMap.centerOn([lon, lat]);
}
// Finestra di rilevamento: ricerca, risultato oppure spiegazione del problema con l'inserimento a mano.
let locating = 0;                          // una ricerca annullata non deve più scrivere nulla
function locateView(state, icon, title, body, buttons) {
  const box = $("locate");
  box.className = state;
  box.innerHTML = `<div class="pin">${icon}</div><h2>${title}</h2>${body}<div class="msgfoot">${buttons}</div>`;
  if (!box.open) box.showModal();
}
const closeButton = label => `<button data-locate="close">${label}</button>`;
const distanceText = meters => meters < 1000 ? Math.round(meters) + " m" : Math.round(meters / 1000) + " km";
let watching = null, best = null;
const stopWatching = () => { if (watching !== null) navigator.geolocation.clearWatch(watching); watching = null; };
const osHelp = () => /Windows/.test(navigator.userAgent) ? "Consenti l'accesso nel browser e in Windows (Impostazioni → Privacy → Posizione)."
  : /Mac/.test(navigator.userAgent) ? "Consenti l'accesso nel browser e in Impostazioni di Sistema → Privacy → Localizzazione."
  : "Consenti l'accesso nel browser. Su Linux molti browser non hanno un servizio di posizione preciso.";
const MANUAL_HELP = "Puoi anche scrivere le coordinate, o incollare un link di Google Maps, nel campo accanto al pulsante.";
const COARSE = 5000;                       // oltre, è una stima dalla connessione: non si salva da sola
// Ascolta per qualche secondo e tiene la lettura più precisa: la prima è spesso la peggiore.
function locate() {
  const ticket = ++locating;
  stopWatching(); best = null;
  locateView("searching", "📡", "Rilevamento in corso",
    "<p>Cerco la posizione di questo computer con le reti Wi-Fi vicine. Se compare la richiesta, scegli <b>Consenti</b>.</p>", closeButton("Annulla"));
  let lastError = null;
  const finish = async () => {
    if (ticket !== locating) return;
    stopWatching(); clearTimeout(timer);
    if (!best) return locateFailed(lastError);
    if (best.accuracy > COARSE) return locateResult(false);
    await setHome(best.longitude, best.latitude, best.accuracy);
    if (ticket === locating) { locateResult(true); Sound.play("confirm"); }
  };
  const timer = setTimeout(finish, 20000);
  watching = navigator.geolocation.watchPosition(({ coords }) => {
    if (ticket !== locating) return;
    if (!best || coords.accuracy < best.accuracy) best = coords;
    if (best.accuracy <= 50) return finish();
    locateView("searching", "📡", "Sto affinando la posizione",
      `<p class="coords">${best.latitude.toFixed(5)}, ${best.longitude.toFixed(5)}</p><p>Precisione attuale: ±${distanceText(best.accuracy)}</p>`,
      closeButton("Annulla") + `<button class="primary" data-locate="use">Usa questa</button>`);
  }, error => {
    lastError = error;
    if (error.code === 1 || !best) finish();
  }, { enableHighAccuracy: true, timeout: 20000, maximumAge: 0 });
  locate.finish = finish;
}
function locateResult(saved) {
  const { latitude, longitude, accuracy } = best;
  const quality = accuracy <= 100 ? "Ottima" : accuracy <= 1000 ? "Buona" : accuracy <= COARSE ? "Approssimativa" : "Troppo vaga";
  const country = saved ? `<div><dt>Paese</dt><dd>${esc(worldMap.byCode.get(worldMap.home)?.n || "-")}</dd></div>` : "";
  locateView(accuracy > 1000 ? "rough" : "found", "📍", saved ? "Posizione trovata" : "Posizione troppo vaga",
    `<p class="coords">${latitude.toFixed(5)}, ${longitude.toFixed(5)}</p>
     <dl><div><dt>Precisione</dt><dd>±${distanceText(accuracy)}</dd></div><div><dt>Qualità</dt><dd>${quality}</dd></div>${country}</dl>
     ${saved ? (accuracy > 100 ? `<p>Se il punto non è giusto, correggilo a mano. ${MANUAL_HELP}</p>` : "")
       : `<p>È solo una stima dalla connessione Internet e può sbagliare di molti chilometri, quindi non l'ho salvata. ${MANUAL_HELP}</p>`}`,
    `<button data-locate="retry">Riprova</button>` + (saved ? `<button class="primary" data-locate="close">Va bene</button>`
      : `<button data-locate="save">Usala comunque</button><button class="primary" data-locate="close">Chiudi</button>`));
}
function locateFailed(error) {
  const denied = error?.code === 1;
  locateView("failed", "⚠", denied ? "Posizione non consentita" : "Posizione non disponibile",
    `<p>${denied ? osHelp() : "Controlla che il Wi-Fi e la posizione del computer siano accesi. " + osHelp()}</p><p>${MANUAL_HELP}</p>`,
    `<button data-locate="retry">Riprova</button><button class="primary" data-locate="close">Chiudi</button>`);
}
// Coordinate da testo libero: "41.9, 12.5", "41,9 12,5", gradi-primi-secondi o un link di Google Maps.
function parseCoords(text) {
  const value = text.trim();
  const pair = (lat, lon) => Math.abs(lat) <= 90 && Math.abs(lon) <= 180 ? [lat, lon] : null;
  let m = value.match(/!3d(-?\d+(?:\.\d+)?)!4d(-?\d+(?:\.\d+)?)/)                       // il segnaposto del link
    || value.match(/[?&](?:q|ll|query|destination)=(-?\d+(?:\.\d+)?)(?:,|%2C)(-?\d+(?:\.\d+)?)/i)
    || value.match(/@(-?\d+(?:\.\d+)?),(-?\d+(?:\.\d+)?)/)                                // altrimenti il centro della mappa
    || value.match(/^(-?\d+(?:\.\d+)?)\s*[,; ]\s*(-?\d+(?:\.\d+)?)$/);
  if (m) return pair(Number(m[1]), Number(m[2]));
  m = value.match(/^(-?\d+,\d+)\s*[; ]\s*(-?\d+,\d+)$/);                                // virgola decimale
  if (m) return pair(Number(m[1].replace(",", ".")), Number(m[2].replace(",", ".")));
  const dms = [...value.matchAll(/(\d+)\s*°\s*(\d+)\s*['′]\s*([\d.]+)\s*(?:"|″|'')\s*([NSEWO])/gi)];
  if (dms.length === 2 && /[NS]/i.test(dms[0][4]) && /[EWO]/i.test(dms[1][4])) {
    const [lat, lon] = dms.map(p => (Number(p[1]) + p[2] / 60 + p[3] / 3600) * (/[SWO]/i.test(p[4]) ? -1 : 1));
    return pair(lat, lon);
  }
  return null;
}
$("mapLocate").onclick = locate;
$("locate").addEventListener("click", e => {
  const action = e.target.closest("[data-locate]")?.dataset.locate;
  if (action === "retry") locate();
  else if (action === "close") $("locate").close();
  else if (action === "use") locate.finish();
  else if (action === "save") setHome(best.longitude, best.latitude, best.accuracy).then(() => $("locate").close()).catch(fail);
});
$("locate").addEventListener("close", () => { locating++; stopWatching(); });
$("mapCoords").onkeydown = e => {
  if (e.key !== "Enter") return;
  const point = parseCoords($("mapCoords").value);
  if (!point) { toast("Scrivi latitudine e longitudine, per esempio 41.90000, 12.50000, oppure incolla un link di Google Maps.", "LOW"); return; }
  $("mapCoords").value = "";
  setHome(point[1], point[0]).catch(fail);
};

let devAt = 0, devKey = "", devBusy = false;
const DEV_ICON = { Monitor: "pcs", Audio: "sound", Bluetooth: "wifi", "Schede di rete": "Switch", Dischi: "IoT", Stampanti: "Stampante",
  Fotocamere: "Telecamera", "Telefoni e memorie": "Smartphone", "Mouse e touchpad": "devices", Tastiere: "dashboard" };
async function renderDevices() {
  if (devBusy || Date.now() - devAt < 15000) return;
  devBusy = true;
  try {
    const data = await api("/api/peripherals");
    devAt = Date.now();
    $("devStatus").textContent = data.error || `${data.devices.length} dispositivi presenti adesso (USB, Bluetooth, monitor, dischi, audio).`;
    const key = JSON.stringify(data.devices);
    if (key === devKey) return;
    devKey = key;
    const groups = {};
    for (const d of data.devices) (groups[d.group] ||= []).push(d);
    $("devGrid").innerHTML = Object.entries(groups).map(([group, list]) => `<div class="devcard"><h4>${iconSvg(DEV_ICON[group] || "Sconosciuto")} ${esc(group)} <span class="muted">${list.length}</span></h4>
      <ul>${list.map(d => `<li>${esc(d.name)}${d.bus ? ` <small>${esc(d.bus)}</small>` : ""}</li>`).join("")}</ul></div>`).join("");
  } finally { devBusy = false; }
}

function renderProblems() {
  const items = [];
  for (const s of state.sensors) if (s.state === "errore") items.push(["HIGH", "Sensore " + s.name, s.error]);
  if (state.stats.drops) items.push(["MEDIUM", "Pacchetti persi", `${state.stats.drops} pacchetti non analizzati: il traffico supera la capacità.`]);
  for (const h of state.hosts) {
    if (h.ports.includes(23)) items.push(["HIGH", `Telnet aperto su ${h.ip}`, "Telnet trasmette le password in chiaro: disattivalo."]);
    if (h.ports.includes(21)) items.push(["MEDIUM", `FTP aperto su ${h.ip}`, "FTP non è cifrato: preferisci SFTP."]);
    if (h.ports.includes(5555)) items.push(["HIGH", `ADB di rete aperto su ${h.ip}`, "Chiunque in rete può controllare il dispositivo Android."]);
    if (h.ports.includes(3389)) items.push(["LOW", `Desktop remoto su ${h.ip}`, "Verifica che sia voluto e protetto."]);
    if (h.type === "Sconosciuto") items.push(["INFORMATION", `Dispositivo non riconosciuto ${h.ip}`, "Controlla che sia tuo."]);
  }
  for (const e of state.events) if (e.risk >= 40) items.push([e.severity, `${e.name} — ${e.src || e.dst}`, e.mitigation, e.id]);
  items.sort((a, b) => SEVERITY_ORDER.indexOf(b[0]) - SEVERITY_ORDER.indexOf(a[0]));
  $("problemList").innerHTML = items.map(i => `<div class="card sev-${i[0]}" ${i[3] ? `data-event="${esc(i[3])}"` : ""}>${badge(i[0])} <b>${esc(i[1])}</b><div class="muted">${esc(i[2])}</div></div>`).join("")
    || `<div class="card sev-NORMAL">${badge("NORMAL")} Nessun problema rilevato nei dati disponibili.</div>`;
}

const wifiFilter = { wifi: { sec: "", band: "" }, wifiFree: { sec: "", band: "" } };
let wifiArchive = [];
async function renderWifi(name) {
  const free = name === "wifiFree", box = $("page-" + name), filter = wifiFilter[name];
  wifiArchive = await api("/api/wifi");
  const visible = new Set(state.wifi.networks.map(n => n.bssid));
  const rows = wifiArchive.filter(n => (!free || n.security === "Aperta" || n.security === "OWE") && (!filter.sec || n.security === filter.sec) && (!filter.band || n.band === filter.band))
    .sort((a, b) => (visible.has(b.bssid) - visible.has(a.bssid)) || b.rssi - a.rssi);
  const securities = free ? ["Aperta", "OWE"] : ["Aperta", "OWE", "WPA", "WPA2", "WPA2/WPA3", "WPA3", "Enterprise", "WEP"];
  const option = (list, current, all) => `<option value="">${all}</option>` + list.map(v => `<option ${v === current ? "selected" : ""}>${v}</option>`).join("");
  if (box.contains(document.activeElement) && document.activeElement.tagName === "SELECT") return;
  box.innerHTML = `<div class="filters"><h2>${free ? "Wi-Fi Free: reti senza password" : "Wi-Fi Discovery"}</h2>
      <span class="muted">${state.wifi.scanning ? "scansione in corso…" : state.wifi.last ? "ultima scansione " + clock(state.wifi.last) : ""}</span><span class="grow"></span>
      <select data-wf="sec">${option(securities, filter.sec, "Ogni sicurezza")}</select><select data-wf="band">${option(["2.4 GHz", "5 GHz", "6 GHz"], filter.band, "Ogni banda")}</select>
      <button data-wifi="scan" class="primary">Scansiona</button><button data-wifi="captive" title="Solo per la rete a cui sei già collegato">Verifica captive portal</button>
      <button data-export="wifi:csv">CSV</button><button data-export="wifi:json">JSON</button></div>
    ${state.wifi.error ? `<div class="card sev-MEDIUM">${esc(state.wifi.error)}</div><br>` : ""}
    ${free ? "<p class='muted'><b>Aperta</b>: nessuna password e nessuna cifratura. <b>OWE</b>: nessuna password ma traffico cifrato. NetRADAR non si collega mai da solo.</p>" : ""}
    <div class="tablewrap"><table><thead><tr><th>SSID</th><th>BSSID</th><th>Sicurezza</th><th>Segnale</th><th>Qualità</th><th>Frequenza</th><th>Canale</th><th>Banda</th><th>Prima volta</th><th>Ultima</th><th>Volte</th><th>Captive</th></tr></thead><tbody>
    ${rows.map(n => `<tr class="${visible.has(n.bssid) ? "" : "false"}"><td><b>${esc(n.ssid)}</b></td><td class="mono">${esc(n.bssid)}</td><td style="color:${n.security === "Aperta" ? "#facc15" : n.security === "OWE" ? "#2ee6a0" : ""}">${n.security}</td>
      <td>${n.rssi} dBm</td><td><progress max="100" value="${n.quality}"></progress></td><td>${n.frequency} MHz</td><td>${n.channel}</td><td>${n.band}</td><td>${when(n.first_seen)}</td><td>${when(n.last_seen)}</td><td>${n.sightings}</td><td>${esc(n.captive || "-")}</td></tr>`).join("")
      || `<tr><td colspan="12" class="muted">${free ? "Nessuna rete aperta trovata." : "Nessuna rete rilevata."}</td></tr>`}
    </tbody></table></div><p class="muted">Le righe attenuate sono reti viste in passato. Il segnale non permette di stabilire distanza o direzione.</p>`;
}

/* ---------------------------------------------------------------- dashboard e grafici */
let trend = { ts: [], attacks: [], other: 0 };
async function renderDashboard() {
  const s = state.summary, t = state.stats, risk = state.risk.score;
  const active = state.sensors.filter(x => x.state === "attivo").length;
  // [etichetta, valore, unità, icona, colore]; il colore d'allarme compare solo quando c'è qualcosa da guardare
  const calm = "#5b7a93", alarm = (n, color) => n > 0 ? color : calm;
  const rate = bytes => { const [value, unit = ""] = String(human(bytes)).split(/(?<=\d) ?(?=[A-Za-z])/); return [value, unit + "B/s"]; };
  const groups = [
    ["Sicurezza (ultime 24 ore)", [["Rischio complessivo", risk, "/ 100", "problems", risk >= 60 ? "#ff4757" : risk >= 30 ? "#fb923c" : "#2ee6a0", risk],
      ["Minacce critiche", s.critical, "", "events", alarm(s.critical, "#ff1f3d")], ["Scansioni Nmap", s.nmap, "", "radar", alarm(s.nmap, "#d95926")],
      ["Eventi SSH", s.ssh, "", "wifiFree", alarm(s.ssh, "#d55181")], ["Anomalie e DoS", s.anomaly + s.dos, "", "Sconosciuto", alarm(s.anomaly + s.dos, "#c98500")],
      ["IP sospetti", s.suspicious_ips.length, "", "Sorgente esterna", alarm(s.suspicious_ips.length, "#ff4757")]]],
    ["Rete", [["Dispositivi monitorati", state.hosts.length, "", "pcs", "#3987e5"], ["Connessioni attive", t.connections, "", "Switch", "#9085e9"],
      ["Pacchetti al secondo", human(t.pps), "", "devices", "#3987e5"], ["Pacchetti analizzati", human(t.total_packets), "", "dashboard", "#3987e5"],
      ["Traffico in entrata", ...rate(t.bytes_in), "map", "#199e70"], ["Traffico in uscita", ...rate(t.bytes_out), "map", "#d95926"]]],
    ["Wi-Fi e sistema", [["Reti Wi-Fi", state.wifi.total, "", "wifi", "#9085e9"], ["Wi-Fi aperte", state.wifi.open, "", "wifiFree", alarm(state.wifi.open, "#c98500")],
      ["Sensori attivi", active, `/ ${state.sensors.length}`, "radar", active === state.sensors.length ? "#2ee6a0" : "#fb923c"],
      ["CPU del programma", t.cpu, "%", "IoT", "#199e70"], ["Memoria", t.memory, "MB", "IoT", "#199e70"], ["Pacchetti persi", t.drops, "", "events", alarm(t.drops, "#fb923c")]]],
  ];
  $("tiles").innerHTML = groups.map(([title, list]) => `<h3>${title}</h3><div class="kpis">${list.map(([label, value, unit, icon, color, meter]) =>
    `<div class="kpi" style="--c:${color}"><i>${iconSvg(icon)}</i><div><span>${label}</span><b>${esc(value)}<small>${esc(unit)}</small></b></div>
     ${meter === undefined ? "" : `<div class="gauge"><u style="width:${Math.min(100, meter)}%"></u></div>`}</div>`).join("")}</div>`).join("");
  drawDonut(s);
  const top = Math.max(1, ...Object.values(s.by_severity));
  $("bySeverity").innerHTML = SEVERITY_ORDER.slice().reverse().map(v => `<div class="bar sev-${v}" title="${SEVERITY_TEXT[v]}">${badge(v)}<div><i style="width:${(s.by_severity[v] || 0) / top * 100}%"></i></div><span>${s.by_severity[v] || 0}</span></div>`).join("");
  $("suspicious").innerHTML = s.suspicious_ips.map(ip => `<button data-search="${esc(ip)}">${esc(ip)}</button> `).join("") || "<span class='muted'>Nessuno.</span>";
  await refreshAttacks();
}

// colori categorici fissi (passi per fondo scuro): ogni tipo mantiene sempre il suo
const EVENT_TYPES = [["Scansioni Nmap", "nmap", "#3987e5"], ["SSH", "ssh", "#199e70"], ["Anomalie", "anomaly", "#c98500"], ["DoS", "dos", "#9085e9"]];
function drawDonut(summary) {
  const parts = EVENT_TYPES.map(([name, key, color]) => ({ name, color, n: summary[key] })), total = parts.reduce((a, p) => a + p.n, 0);
  let offset = 25;                               // si parte in alto
  const arcs = parts.filter(p => p.n).map(p => {
    const share = p.n / total * 100, gap = share < 100 ? .8 : 0;
    const arc = `<circle r="15.915" cx="21" cy="21" stroke="${p.color}" stroke-dasharray="${Math.max(.5, share - gap)} ${100 - Math.max(.5, share - gap)}" stroke-dashoffset="${offset}"/>`;
    offset -= share;
    return arc;
  }).join("");
  $("byType").innerHTML = `<svg viewBox="0 0 42 42" class="donut"><circle r="15.915" cx="21" cy="21" class="track"/>${arcs}<text x="21" y="21">${total}</text><text x="21" y="27" class="sub">eventi</text></svg>
    <ul>${parts.map(p => `<li><i style="background:${p.color}"></i>${p.name}<b>${p.n}</b><span>${total ? Math.round(p.n / total * 100) : 0}%</span></li>`).join("")}</ul>`;
}

// Dieci grafici piccoli, uno per attacco: ognuno col suo colore fisso, stesso asse del tempo, scala propria indicata nel riquadro.
// I riquadri si creano una volta sola, così il passaggio del mouse e la tastiera non li perdono a ogni aggiornamento.
// Nello stesso ordine dell'elenco degli attacchi: il colore segue l'attacco, non il numero di eventi.
const ATTACK_COLORS = ["#3b8ef0", "#22c3d6", "#f2883a", "#f2cc3d", "#f0524f", "#ec5fb0", "#9d7bf2", "#35c46a", "#a8cf3a", "#c9966b"];
let refreshing = false;
async function refreshAttacks() {
  if (refreshing) return;                  // mai due richieste insieme: la più vecchia sovrascriverebbe la nuova
  refreshing = true;
  try {
    const range = $("chartRange").value, data = await api("/api/attacktrend?range=" + range);
    if (range !== $("chartRange").value) return;
    trend = data;
    renderAttacks();
    $("attackLive").textContent = "● aggiornato alle " + clock(Date.now() / 1000);
  } finally { refreshing = false; }
}
const timeLabel = ts => {
  const span = trend.ts[trend.ts.length - 1] - trend.ts[0];
  return span > 90000 ? new Date(ts * 1000).toLocaleDateString("it-IT", { day: "2-digit", month: "2-digit" }) : clock(ts);
};
const LIVE_SECONDS = 120;
function renderAttacks() {
  const grid = $("attackGrid");
  if (!grid.children.length) {
    grid.innerHTML = trend.attacks.map((a, i) => `<button type="button" class="attack" data-attack="${i}">
      <span class="head"><b>${esc(a.name)}</b><strong></strong></span><small>${esc(a.about)}</small>
      <canvas></canvas><span class="foot"></span></button>`).join("");
    for (const card of grid.children) {
      card.style.setProperty("--c", ATTACK_COLORS[card.dataset.attack]);
      const canvas = card.querySelector("canvas");
      canvas.onpointermove = e => { card.hover = e.offsetX / canvas.clientWidth; drawAttack(card); };
      canvas.onpointerleave = () => { card.hover = null; drawAttack(card); };
      card.onclick = () => { const a = trend.attacks[card.dataset.attack]; if (a.id) openEvent(a.id); };
    }
  }
  // In cima chi sta ricevendo eventi, dal più recente; gli altri sotto, nell'ordine dell'elenco.
  const latest = card => { const a = trend.attacks[card.dataset.attack]; return a.count ? a.last : 0; };
  const order = [...grid.children].sort((a, b) => latest(b) - latest(a) || a.dataset.attack - b.dataset.attack);
  if (order.some((card, i) => card !== grid.children[i])) {      // si sposta solo se l'ordine è cambiato
    const focused = document.activeElement;
    grid.append(...order);
    if (grid.contains(focused)) focused.focus({ preventScroll: true });
  }
  for (const card of grid.children) {
    const a = trend.attacks[card.dataset.attack];
    card.classList.toggle("seen", a.count > 0);
    const live = a.count > 0 && Date.now() / 1000 - a.last < LIVE_SECONDS;
    card.classList.toggle("live", live);                             // il grafico che sta rilevando è in primo piano
    if (card.lastSeen !== undefined && a.last > card.lastSeen) {      // nuova attività: il riquadro lampeggia
      card.classList.remove("flash"); void card.offsetWidth; card.classList.add("flash");
      if (live && card === grid.firstElementChild) card.scrollIntoView({ block: "nearest" });
    }
    card.lastSeen = a.last;
    card.title = a.count ? "Apri l'ultimo evento: cosa è successo e cosa fare" : "Nessun evento nel periodo";
    card.querySelector("strong").textContent = a.count;
    card.querySelector(".foot").textContent = live ? "● RILEVATO ORA · " + when(a.last) : a.last ? "ultimo " + when(a.last) : "nessuno nel periodo";
  }
  $("attackOther").textContent = trend.other ? `Altri eventi fuori da queste dieci famiglie (anomalie statistiche, pacchetti malformati): ${trend.other}.` : "";
  drawCharts();
}
function drawAttack(card) {
  const color = ATTACK_COLORS[card.dataset.attack];
  const canvas = card.querySelector("canvas"), values = trend.attacks[card.dataset.attack].series, box = canvas.getBoundingClientRect();
  if (!box.width || values.length < 2) return;
  const ratio = devicePixelRatio || 1;
  canvas.width = box.width * ratio; canvas.height = box.height * ratio;
  const c = canvas.getContext("2d"); c.scale(ratio, ratio);
  const left = 24, right = 6, top = 8, bottom = 16, w = box.width - left - right, h = box.height - top - bottom;
  const max = Math.max(1, Math.ceil(Math.max(...values) / 2)) * 2;      // numeri interi sull'asse
  const x = i => left + i / (values.length - 1) * w, y = v => top + h - v / max * h;
  c.font = "11px Segoe UI"; c.fillStyle = "#7f97ab"; c.strokeStyle = "#1b2f45"; c.textAlign = "right";
  for (const v of [0, max]) { c.beginPath(); c.moveTo(left, y(v)); c.lineTo(left + w, y(v)); c.stroke(); c.fillText(human(v), left - 5, y(v) + 4); }
  c.textAlign = "left"; c.fillText(timeLabel(trend.ts[0]), left, box.height - 3);
  c.textAlign = "right"; c.fillText(timeLabel(trend.ts[trend.ts.length - 1]), left + w, box.height - 3);
  const fill = c.createLinearGradient(0, top, 0, top + h);
  fill.addColorStop(0, color + "66"); fill.addColorStop(1, color + "00");
  c.fillStyle = fill; c.beginPath(); c.moveTo(left, top + h);
  values.forEach((v, i) => c.lineTo(x(i), y(v)));
  c.lineTo(left + w, top + h); c.fill();
  c.strokeStyle = color; c.lineWidth = 2; c.lineJoin = "round"; c.beginPath();
  values.forEach((v, i) => i ? c.lineTo(x(i), y(v)) : c.moveTo(x(i), y(v)));
  c.stroke();
  if (card.hover != null) {
    const i = Math.max(0, Math.min(values.length - 1, Math.round((card.hover * box.width - left) / w * (values.length - 1))));
    c.strokeStyle = "#7f97ab"; c.lineWidth = 1; c.beginPath(); c.moveTo(x(i), top); c.lineTo(x(i), top + h); c.stroke();
    c.fillStyle = color; c.beginPath(); c.arc(x(i), y(values[i]), 4, 0, Math.PI * 2); c.fill();
    const text = `${timeLabel(trend.ts[i])}: ${values[i]}`;
    c.textAlign = "left"; const width = c.measureText(text).width + 12, bx = Math.max(0, Math.min(x(i) + 8, box.width - width));
    c.fillStyle = "#081220"; c.fillRect(bx, top, width, 18); c.fillStyle = "#e4f1f7"; c.fillText(text, bx + 6, top + 13);
  }
}
function drawCharts() {
  for (const card of $("attackGrid").children) drawAttack(card);
  const table = $("chartData");
  if (table.hidden) return;
  const scroll = table.querySelector(".tablewrap"), left = scroll?.scrollLeft, up = scroll?.scrollTop;
  table.innerHTML = "<div class='tablewrap'><table><tr><th>Fino a</th>" + trend.attacks.map(a => `<th>${esc(a.name)}</th>`).join("") + "</tr>"
    + trend.ts.map((ts, i) => `<tr><td>${when(ts)}</td>${trend.attacks.map(a => `<td>${a.series[i]}</td>`).join("")}</tr>`).reverse().join("") + "</table></div>";
  if (scroll) { table.firstChild.scrollLeft = left; table.firstChild.scrollTop = up; }
}

/* ---------------------------------------------------------------- impostazioni */
const RULE_LABELS = { vertical_ports: "Porte per scan verticale", stealth_ports: "Porte per scan stealth", horizontal_hosts: "Host per scan orizzontale",
  ping_hosts: "Host per ping sweep", arp_hosts: "Host per scoperta ARP", ssh_attempts: "Tentativi SSH al minuto", auth_failures: "Login falliti (10 min)",
  syn_flood_pps: "SYN flood (pacchetti/s)", udp_flood_pps: "UDP flood (pacchetti/s)", icmp_flood_pps: "ICMP flood (pacchetti/s)",
  dns_unique_subdomains: "Sottodomini DNS sospetti", nxdomain_per_minute: "NXDOMAIN al minuto", lateral_hosts: "Host per movimento laterale",
  exfil_bytes: "Byte in uscita sospetti (5 min)", zscore: "Soglia statistica (deviazioni)", ml_threshold: "Soglia machine learning (0-1)",
  learning_minutes: "Minuti di apprendimento" };

function renderSounds() {
  $("soundExtras").checked = Sound.extras;
  $("soundExtras").onchange = () => { Sound.extras = $("soundExtras").checked; };
  $("soundTable").innerHTML = "<tr><th>Suono</th><th>Categoria attiva</th><th></th></tr>" + Object.entries(Sound.LIBRARY).map(([id, s]) =>
    `<tr><td>${s.name}</td><td><label><input type="checkbox" data-cat="${s.cat}" ${Sound.settings.disabled.includes(s.cat) ? "" : "checked"}> ${s.cat}</label></td><td><button data-preview="${id}">▶</button></td></tr>`).join("");
}

async function renderSettings() {
  const audio = Sound.settings;
  for (const input of document.querySelectorAll("[data-vol]")) input.value = audio[input.dataset.vol];
  $("cooldown").value = audio.cooldown_s;
  const alerts = state.settings.alerts;
  $("alertLevel").value = alerts.level;
  $("alertPause").value = alerts.pause_min;
  for (const box of document.querySelectorAll("[data-alert]")) box.checked = !alerts.muted.includes(box.dataset.alert);
  $("retention").value = state.settings.retention_days;
  $("wifiInterval").value = state.settings.wifi_interval_s;
  renderSounds();
  const data = await api("/api/rules");
  $("ruleForm").innerHTML = Object.entries(RULE_LABELS).map(([k, label]) => `<label class="row">${label}<input type="number" step="any" data-rule="${k}" value="${data.rules[k]}"></label>`).join("");
  $("trusted").value = data.rules.trusted_sources.join(" ");
  $("ruleVersions").innerHTML = data.versions.map(v => `<option value="${v.version}">v${v.version} · ${when(v.ts)} · ${esc(v.note)}</option>`).join("") || "<option value=''>nessuna versione salvata</option>";
  renderSensors();
}

function renderSensors() {
  const l = state.learning;
  setHTML($("sensorList"), state.sensors.map(s => `<div class="row"><span class="chip ${s.state}"><i></i>${esc(s.name)}</span><span class="muted">${esc(s.state)} ${s.received ? "· " + human(s.received) : ""} ${s.error ? "· " + esc(s.error) : ""}</span></div>`).join("")
    + `<p class="muted">Apprendimento: ${l.active ? `in corso (${l.elapsed_min}/${l.target_min} min)` : "completato"} · campioni ML ${l.samples} · modello ${l.ml_ready ? "pronto" : "non ancora pronto"}</p>`);
}

async function saveSettings(changes) {
  try { state.settings = await api("/api/settings", changes); Sound.configure(state.settings.audio); applyHeader(); }
  catch (error) { fail(error); }
}
const saveAudio = changes => { Sound.configure(changes); saveSettings({ audio: Sound.settings }); };

function applyHeader() {
  $("profile").value = Sound.settings.profile;
  $("mute").innerHTML = iconSvg(Sound.settings.muted || Sound.settings.profile === "silent" ? "soundOff" : "sound");
  $("clearUndo").hidden = !state.settings.cleared_at;
  radar.low = state.settings.low_power;
  document.body.classList.toggle("low", radar.low);
  $("lowPower").classList.toggle("on", radar.low);
  radar.sweeping = state.settings.sweep;
  $("sweep").textContent = radar.sweeping ? "⏸" : "▶";
}

/* ---------------------------------------------------------------- ciclo principale */
function renderPage() {
  if (!state) return;
  const jobs = { map: renderMap, pcs: () => { renderPcs(); return renderDevices(); }, dashboard: renderDashboard, events: renderEvents, devices: renderHosts, problems: renderProblems,
    wifi: () => renderWifi("wifi"), wifiFree: () => renderWifi("wifiFree"), settings: renderSensors };
  if (jobs[page]) Promise.resolve(jobs[page]()).catch(fail);
}

function showPage(name) {
  page = name;
  for (const b of document.querySelectorAll("#nav button")) b.classList.toggle("on", b.dataset.page === name);
  for (const s of document.querySelectorAll(".page")) s.classList.toggle("on", s.id === "page-" + name);
  if (name === "settings" && state) renderSettings().catch(fail); else renderPage();
}

let tick = 0;
async function poll() {
  try {
    state = await api("/api/state?since=" + seq);
    offline = 0;
    const fresh = state.notifications;
    if (state.seq < seq) seq = 0; else seq = state.seq;
    if (first) boot();
    // Le interfacce possono essere lette qualche secondo dopo l'avvio.
    const adapter = state.network.adapters[0];
    if (adapter && !rangeFilled && !publicMode) {
      rangeFilled = true;
      if (!$("range").value) $("range").value = adapter.ip.replace(/\.\d+$/, ".0/24");
    }
    const d = state.discovery;
    $("status").textContent = d.status;
    $("progress").value = d.total ? d.done / d.total : 0;
    $("start").disabled = d.running || d.busy;
    $("stop").disabled = !d.running;
    const self = state.network.adapters.map(a => a.ip).concat("127.0.0.1", "::1");
    radar.update(state.hosts, state.events, state.wifi.networks.filter(n => n.security === "Aperta" || n.security === "OWE"), self);
    if (radar.selected) renderSelected(radar.contacts.get(radar.selected));
    $("feed").innerHTML = state.events.slice(0, 25).map(feedItem).join("") || "<li class='sev-NORMAL'>Nessun evento nell'ultima ora.</li>";
    const counts = {};
    for (const h of state.hosts) counts[h.type] = (counts[h.type] || 0) + 1;
    drawLegend(counts);
    $("riskBar").style.width = state.risk.score + "%";
    $("riskBar").style.background = SEVERITY_COLOR[state.risk.level];
    $("riskText").textContent = state.risk.score;
    $("riskText").style.color = SEVERITY_COLOR[state.risk.level];
    setHTML($("sensorStrip"), state.sensors.map(s => `<span class="chip ${s.state}" title="${esc(s.error)}"><i></i>${esc(s.name)}</span>`).join("")
      + (state.learning.active ? "<span class='chip'>apprendimento baseline</span>" : ""));
    if (!first) handleNotifications(fresh);
    first = false;
    tick++;
    if (page !== "events" && page !== "settings" && (page !== "dashboard" || tick % 5 === 1)) renderPage();
    else if (page === "events" && tick % 4 === 0) renderPage();
    else if (page === "dashboard") refreshAttacks().catch(fail);
    else if (page === "settings") renderSensors();
  } catch (error) {
    if (++offline === 3) { radar.active = false; toast("Collegamento con il motore perso.", "CRITICAL"); Sound.play("error"); }
  }
  if (offline === 0) radar.active = true;
  setTimeout(poll, 1000);
}

// Filtro dei soli avvisi (finestra e suono): radar, elenchi, mappa e archivio ricevono sempre tutto.
const alerted = new Map();                 // tipo|sorgente|gravità -> ultimo avviso
function wantsAlert(n) {
  const { level, pause_min, muted } = state.settings.alerts;
  if (level === "NONE" || SEVERITY_ORDER.indexOf(n.severity) < SEVERITY_ORDER.indexOf(level)) return false;
  if (n.severity !== "CRITICAL" && muted.includes(n.category)) return false;          // i CRITICAL passano
  const key = `${n.name}|${n.src}|${n.severity}`;                                    // se si aggrava avvisa di nuovo
  if (Date.now() - (alerted.get(key) || 0) < pause_min * 60000) return false;
  alerted.set(key, Date.now());
  return true;
}
function handleNotifications(list) {
  for (const n of list) {
    if (n.type === "host") Sound.play("target_new");
    else if (n.type === "wifi_open" && state.settings.alerts.level !== "NONE" && !state.settings.alerts.muted.includes("wifi")) { Sound.play("wifi_open"); toast(`Nuova rete aperta: <b>${esc(n.ssid)}</b>`, "LOW", () => showPage("wifiFree")); }
    else if (n.type === "event" && n.category !== "wifi") {
      radar.alert(n);
      if (wantsAlert(n)) {
        Sound.play(["nmap", "ssh", "dos"].includes(n.category) ? "attack" : n.severity === "CRITICAL" ? "critical" : CATEGORY_SOUND[n.category]);
        if (!document.fullscreenElement?.classList.contains("mapstage")) toast(`${badge(n.severity)}<b>${esc(n.name)}</b><small>${esc(n.src || "più sorgenti")} → ${esc(n.dst || "rete")}</small>`, n.severity, () => openEvent(n.id));
      }
    }
  }
}

function boot() {
  Sound.configure(state.settings.audio);
  radar.pinned = { ...state.settings.positions };
  applyHeader();
  $("version").textContent = state.version;
  $("bootVersion").textContent = state.version;      // sempre la versione del programma in esecuzione
  Sound.play("intro");
}

let introTimer = 0;
function endIntro() {
  // Senza dati dal motore non si chiude: la pagina sotto sarebbe vuota.
  if (!state || $("boot").classList.contains("done")) return;
  clearTimeout(introTimer);
  $("boot").classList.add("done");
  Sound.play("boot_done");
}
$("boot").addEventListener("click", endIntro);

// Barra di avvio: segue le fasi, ma si ferma al 90% finche' il motore non ha risposto; solo allora arriva al 100%.
const BOOT_STEPS = [[0, "Avvio del motore..."], [.22, "Caricamento dei sensori di rete..."], [.48, "Lettura dei dispositivi..."],
  [.74, "Calibrazione del radar..."], [.9, "Quasi pronto..."]];
let bootShown = 0;
(function bootProgress() {
  if ($("boot").classList.contains("done")) return;
  const t = Math.min(1, performance.now() / 6000), target = Math.min(t * t * (3 - 2 * t), state ? 1 : .9);
  bootShown = target >= 1 && target - bootShown < .004 ? 1 : bootShown + (target - bootShown) * .12;
  const percent = Math.round(bootShown * 100);
  $("bootBar").style.width = percent + "%";
  $("bootPct").textContent = percent + "%";
  $("boot").querySelector(".load").setAttribute("aria-valuenow", percent);
  $("bootText").textContent = bootShown >= 1 ? "Sistema operativo." : !state && bootShown >= .88 ? "In attesa del motore..." : BOOT_STEPS.findLast(s => bootShown >= s[0])[1];
  if (bootShown >= 1) introTimer = setTimeout(endIntro, 700);
  else requestAnimationFrame(bootProgress);
})();
document.addEventListener("keydown", endIntro);

/* ---------------------------------------------------------------- comandi */
document.addEventListener("pointerdown", () => Sound.unlock(), { once: true });
document.addEventListener("click", async e => {
  const t = e.target.closest("button, [data-event], tr[data-id], tr[data-ip]");
  if (!t) return;
  if (t.dataset.page) { showPage(t.dataset.page); Sound.play("panel_open"); }
  else if (t.dataset.event) { e.preventDefault(); openEvent(t.dataset.event); }
  else if (t.dataset.id) openEvent(t.dataset.id);
  else if (t.dataset.ip) { showPage("radar"); radar.selected = t.dataset.ip; renderSelected(radar.contacts.get(t.dataset.ip)); Sound.play("select"); }
  else if (t.dataset.export) download(...t.dataset.export.split(":"));
  else if (t.dataset.preview) Sound.play(t.dataset.preview, { preview: true });
  else if (t.dataset.search) { $("fSearch").value = t.dataset.search; showPage("events"); }
  else if (t.dataset.wifi === "scan") { await api("/api/wifi/scan", {}).catch(fail); toast("Scansione Wi-Fi avviata."); Sound.play("confirm"); }
  else if (t.dataset.wifi === "captive") { const r = await api("/api/wifi/captive", {}).catch(fail); if (r) toast(esc((r.ssid ? r.ssid + ": " : "") + r.result)); }
  else if (t.dataset.act === "close") closeDrawer();
  else if (t.dataset.act === "note") {
    const text = $("noteText").value.trim();
    if (text) { await api("/api/event/note", { id: drawerId, text }).then(() => Sound.play("confirm")).catch(fail); openEvent(drawerId); }
  } else if (t.dataset.act === "false") { await api("/api/event/false", { id: drawerId, value: t.dataset.value === "1" }).then(() => Sound.play("confirm")).catch(fail); openEvent(drawerId); renderPage(); }
  else if (t.dataset.act === "export") download("event", t.dataset.format, drawerId);
});

$("pcScan").onclick = async () => {
  const adapter = state?.network.adapters[0];
  const range = publicMode || !$("range").value ? adapter && adapter.ip.replace(/\.\d+$/, ".0/24") : $("range").value;
  if (!range) { toast("Rete locale non ancora rilevata, riprova tra qualche secondo.", "LOW"); return; }
  try { await api("/api/discovery", { action: "start", range }); Sound.play("radar_on"); }
  catch (error) { fail(error); }
};
$("pcStop").onclick = () => api("/api/discovery", { action: "stop" }).then(() => Sound.play("confirm")).catch(fail);
$("pcAll").onchange = () => renderPcs();
$("start").onclick = async () => {
  try { await api("/api/discovery", { action: "start", range: $("range").value }); Sound.play("radar_on"); }
  catch (error) { fail(error); }
};
$("stop").onclick = () => api("/api/discovery", { action: "stop" }).then(() => Sound.play("confirm")).catch(fail);
$("range").onkeydown = e => { if (e.key === "Enter") $("start").click(); };
$("privateBtn").onclick = $("publicBtn").onclick = async e => {
  publicMode = e.target === $("publicBtn");
  $("publicBtn").classList.toggle("on", publicMode);
  $("privateBtn").classList.toggle("on", !publicMode);
  if (publicMode) {
    const found = await api("/api/public-ip", {}).catch(fail);
    $("range").value = found?.ip || "";
    toast(found?.ip ? `<b>IP pubblico rilevato</b><code>${esc(found.ip)}</code><small>Scansiona solo indirizzi di cui sei responsabile.</small>`
      : "<b>IP pubblico non rilevato</b><small>Scrivilo a mano nel campo accanto ad AVVIA.</small>");
  } else {
    const a = state?.network.adapters[0];
    $("range").value = a ? a.ip.replace(/\.\d+$/, ".0/24") : "";
  }
};
$("zoomIn").onclick = () => radar.setZoom(radar.zoom * 1.3);
$("zoomOut").onclick = () => radar.setZoom(radar.zoom / 1.3);
$("zoomReset").onclick = () => radar.reset();
$("sweep").onclick = () => saveSettings({ sweep: !state.settings.sweep });
$("arrange").onclick = () => { radar.arrange(); Sound.play("confirm"); };
$("lowPower").onclick = () => saveSettings({ low_power: !state.settings.low_power });
// Pulisci schermo: azzera quello che si vede (radar, feed, contatori, grafici, mappa), non l'archivio.
async function setCleared(value) {
  try {
    state.settings = await api("/api/settings", { cleared_at: value });
    for (const id of ["msg", "drawer"]) { if (id === "msg") $(id).close(); else closeDrawer(); }
    applyHeader(); tick = 0;              // il prossimo aggiornamento (entro un secondo) ridisegna la pagina
    toast(value ? "Schermo pulito. Gli eventi restano nell'archivio." : "Mostro di nuovo tutto."); Sound.play("confirm");
  } catch (error) { fail(error); }
}
$("clearScreen").onclick = () => setCleared(1);
$("clearUndo").onclick = () => setCleared(0);
$("mute").onclick = () => saveAudio({ muted: !Sound.settings.muted });
$("profile").onchange = e => { saveAudio({ profile: e.target.value, muted: false }); Sound.play("confirm"); };
$("fullscreen").onclick = () => document.fullscreenElement ? document.exitFullscreen() : document.documentElement.requestFullscreen();
$("shutdown").onclick = async () => {
  if (!await ask("Arrestare NetRADAR SOC? Il monitoraggio si ferma.", "Arresta")) return;
  Sound.play("shutdown");
  await api("/api/shutdown", {}).catch(fail);
  setTimeout(() => { $("boot").classList.remove("done"); $("bootText").textContent = "Sistema arrestato. Puoi chiudere la finestra."; window.close(); }, 900);
};
for (const input of document.querySelectorAll("[data-vol]")) input.onchange = () => saveAudio({ [input.dataset.vol]: Number(input.value) });
$("alertLevel").onchange = e => saveSettings({ alerts: { level: e.target.value } });
$("alertPause").onchange = e => saveSettings({ alerts: { pause_min: Number(e.target.value) } });
for (const box of document.querySelectorAll("[data-alert]"))
  box.onchange = () => saveSettings({ alerts: { muted: [...document.querySelectorAll("[data-alert]:not(:checked)")].map(b => b.dataset.alert) } });
$("cooldown").onchange = e => saveAudio({ cooldown_s: Number(e.target.value) });
$("soundTable").onchange = e => {
  const cat = e.target.dataset.cat;
  if (!cat) return;
  const disabled = Sound.settings.disabled.filter(x => x !== cat);
  if (!e.target.checked) disabled.push(cat);
  saveAudio({ disabled });
  renderSounds();
};
$("retention").onchange = e => saveSettings({ retention_days: Number(e.target.value) });
$("wifiInterval").onchange = e => saveSettings({ wifi_interval_s: Number(e.target.value) });
$("saveRules").onclick = async () => {
  const rules = { trusted_sources: $("trusted").value.split(/[\s,;]+/).filter(Boolean) };
  for (const input of document.querySelectorAll("[data-rule]")) rules[input.dataset.rule] = Number(input.value);
  try { await api("/api/rules", { rules, note: "Modifica dalle impostazioni" }); Sound.play("confirm"); toast("Regole salvate."); renderSettings(); }
  catch (error) { fail(error); }
};
$("rollback").onclick = async () => {
  const version = Number($("ruleVersions").value);
  if (version) { try { await api("/api/rules/rollback", { version }); Sound.play("confirm"); toast("Versione ripristinata."); renderSettings(); } catch (error) { fail(error); } }
};
for (const id of ["fSearch", "fCategory", "fSeverity", "fTime", "fFalse"]) $(id).oninput = () => renderEvents().catch(fail);
document.addEventListener("change", e => { if (e.target.dataset.wf) { wifiFilter[page][e.target.dataset.wf] = e.target.value; e.target.blur(); renderWifi(page).catch(fail); } });
$("chartRange").onchange = () => renderDashboard().catch(fail);
$("chartTable").onclick = () => { $("chartData").hidden = !$("chartData").hidden; drawCharts(); };
$("pcap").onchange = async e => {
  const file = e.target.files[0];
  if (!file) return;
  toast("Analisi di " + esc(file.name) + " in corso…");
  try {
    const response = await fetch("/api/pcap", { method: "POST", headers: { "X-Token": token, "X-Filename": file.name.replace(/[^\w. -]/g, "_") }, body: file });
    const result = await response.json();
    if (result.error) throw new Error(result.error);
    toast(`${result.packets} pacchetti analizzati, ${result.events} eventi (marcati come PCAP).`);
    Sound.play("confirm");
    renderEvents();
  } catch (error) { fail(error); }
  e.target.value = "";
};
document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });

poll();

// Firma "Armando Grossi": si scrive lettera per lettera seguendo il movimento del mouse sull'intro.
// Se il mouse sta fermo, dopo un attimo la scrittura prosegue da sola, cosi' il nome compare sempre per intero.
(function signature() {
  const name = document.querySelector(".credit b"), cur = name && name.querySelector(".cur");
  if (!name) return;
  const text = "Armando Grossi", letters = [];
  name.textContent = "";
  for (const ch of text) {
    const span = document.createElement("span");
    span.className = "ch"; span.textContent = ch === " " ? "\u00a0" : ch;
    name.append(span); letters.push(span);
  }
  name.append(cur);
  name.setAttribute("aria-label", text);
  let shown = 0, travel = 0, last = null, idle = performance.now() + 2600;     // il blocco compare a 1,8 s: la scrittura da sola parte a 2,6 s
  const write = n => {
    while (n-- > 0 && shown < letters.length) {
      letters[shown].classList.add("on");
      shown++;
    }
    letters[Math.min(shown, letters.length - 1)].before(cur);
    if (shown >= letters.length) name.append(cur);
  };
  if (matchMedia("(prefers-reduced-motion: reduce)").matches) { write(letters.length); return; }
  document.addEventListener("pointermove", e => {
    if (document.getElementById("boot").classList.contains("done")) return;
    if (last) travel += Math.hypot(e.clientX - last[0], e.clientY - last[1]);
    last = [e.clientX, e.clientY];
    const steps = Math.floor(travel / 24);                                       // una lettera ogni 24 px di movimento
    if (steps) { travel -= steps * 24; write(steps); }
    idle = performance.now() + 1100;                                             // dopo 1,1 s di pausa riprende da sola
  });
  (function auto(now) {
    if (shown >= letters.length || document.getElementById("boot").classList.contains("done")) return;
    if (now > idle) { write(1); idle = now + 170; }
    requestAnimationFrame(auto);
  })(performance.now());
})();
