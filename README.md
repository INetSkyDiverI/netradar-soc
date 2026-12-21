<p align="center"><img src="docs/copertina.jpg" alt="NetRADAR SOC: monitoraggio di rete in tempo reale" width="100%"></p>

<h1 align="center">NetRADAR SOC 3.1</h1>

<p align="center"><b>Vede chi è sulla tua rete, riconosce scansioni e intrusioni, ti dice cosa fare.</b></p>

<p align="center">
<img alt="Windows 10%20%7C%2011" src="https://img.shields.io/badge/Windows-10%20%7C%2011-35ffa8?style=for-the-badge&labelColor=06120f">
<img alt="macOS 11%2B" src="https://img.shields.io/badge/macOS-11%2B-5fe4ff?style=for-the-badge&labelColor=06120f">
<img alt="Linux deb%20%7C%20arch%20%7C%20slackware" src="https://img.shields.io/badge/Linux-deb%20%7C%20arch%20%7C%20slackware-ffc14d?style=for-the-badge&labelColor=06120f">
<img alt="Python 3.9%2B" src="https://img.shields.io/badge/Python-3.9%2B-b98cff?style=for-the-badge&labelColor=06120f">
<a href="LICENSE"><img alt="licenza MIT" src="https://img.shields.io/badge/licenza-MIT-35ffa8?style=for-the-badge&labelColor=06120f"></a>
</p>

<p align="center"><a href="README.en.md">English</a> · <a href="#avvio">Avvio</a> · <a href="#matrice-di-rilevamento">Cosa rileva</a></p>

<p align="center"><img src="docs/radar.gif" alt="Il radar dei dispositivi in funzione" width="100%"></p>

## Cosa fa

| | |
|---|---|
| 📡 **Radar dei dispositivi** | Chi è collegato, con icona, colore e latenza |
| 🛡️ **Rilevamento** | Scansioni Nmap, SSH brute force, DoS, ARP spoofing, DNS tunneling |
| 🌍 **Mappa** | Paese di provenienza, con database locale |
| 📈 **Dashboard** | Andamento degli attacchi da un'ora a 30 giorni |
| 🔒 **Privacy** | I dati restano sul tuo computer |

## Schermate

<table>
<tr>
<td width="50%" valign="top"><a href="docs/map.webp"><img src="docs/map.webp" alt="Mappa degli attacchi"></a><br><b>Mappa degli attacchi</b><br>Da quali paesi arrivano le connessioni ostili.</td>
<td width="50%" valign="top"><a href="docs/dashboard.webp"><img src="docs/dashboard.webp" alt="Dashboard"></a><br><b>Dashboard</b><br>Nmap, SSH, anomalie, DoS e i 10 attacchi più comuni.</td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/scheda.webp"><img src="docs/scheda.webp" alt="Chi è e cosa fare"></a><br><b>Chi è e cosa fare</b><br>Ogni indirizzo spiegato in parole semplici, con le contromisure.</td>
<td width="50%" valign="top"><a href="docs/events.webp"><img src="docs/events.webp" alt="Archivio degli eventi"></a><br><b>Archivio degli eventi</b><br>Ricerca, filtri, esportazione e analisi di file PCAP.</td>
</tr>
<tr>
<td width="50%" valign="top"><a href="docs/wifi.webp"><img src="docs/wifi.webp" alt="Inventario Wi-Fi"></a><br><b>Inventario Wi-Fi</b><br>Reti vicine, sicurezza e segnale. Non si collega a nessuna.</td>
<td width="50%" valign="top"><a href="docs/settings.webp"><img src="docs/settings.webp" alt="Impostazioni"></a><br><b>Impostazioni</b><br>Avvisi, audio e soglie di rilevamento.</td>
</tr>
</table>

<p align="center"><sub>Tutte le immagini usano dati dimostrativi: indirizzi, dispositivi e reti sono inventati.</sub></p>

---

**Realizzato da Armando Grossi · 2026**

Piattaforma **difensiva** di monitoraggio della rete: analisi passiva dei pacchetti, rilevamento di scansioni e attacchi,
radar dei dispositivi, inventario Wi-Fi. Usala solo su reti tue o per le quali sei autorizzato.

Python (solo libreria standard) + interfaccia web locale. Lo stesso codice gira su Windows, Linux e macOS (quest'ultimo non ancora provato su un Mac).
La versione classica C++/Direct2D (cartella superiore) resta intatta.

## Novità della 3.4

- **Radar:** la barra di scansione è una sola, sottile e nitida, con una scia a fosforo che sfuma in modo continuo.
- **Avvio:** la firma «Armando Grossi» si scrive lettera per lettera seguendo il movimento del mouse; se il mouse sta fermo si completa da sola.

## Novità della 3.1

- **Dashboard:** un grafico per ciascuno dei 10 attacchi, ognuno col suo colore, aggiornato in tempo reale.
- **Pulisci schermo:** un pulsante azzera quello che vedi; l'archivio degli eventi resta.
- **Grafici:** uno per riga; quello che sta rilevando va in cima e si ingrandisce.
- **Meno falsi positivi:** risposte di TV e telefoni e traffico video non contano più come scansioni o DoS.
- **Cosa fare:** comandi pronti per Windows, Linux o macOS.
- **Posizione:** rilevamento più accurato; a mano si può incollare un link di Google Maps.
- **Linux:** i riquadri dei sensori non vengono più ridisegnati di continuo.

## Avvio

**Windows** — collegamento *NetRADAR SOC* sul desktop, oppure `python -m netradar`.
La cattura dei pacchetti richiede [Npcap](https://npcap.com) (installato anche da Nmap). Senza Npcap funzionano
dispositivi, Wi-Fi e archivio. Per il Wi-Fi Windows può richiedere la posizione attiva.

**Debian 12 / Ubuntu 22.04 o successivo**

```
sudo apt install ./netradar-soc_3.4.0_all.deb
netradar-soc                      # senza privilegi: dispositivi e archivio, niente cattura
sudo netradar-soc --no-browser    # con cattura: apri nel browser (da utente normale) l'indirizzo stampato
```

**Arch Linux**: `sudo pacman -U netradar-soc-3.4.0-1-any.pkg.tar.xz`

**Slackware 15.0 o current**: `installpkg netradar-soc-3.4.0-noarch-1.txz` (da root). Per l'accesso in rete `chmod +x /etc/rc.d/rc.netradar-soc`.

Per la scansione Wi-Fi servono NetworkManager oppure `iw` (con root). Il log SSH è letto da `/var/log/auth.log`
o da `journalctl` (root, o gruppi `adm` / `systemd-journal`).

Opzioni: `--interface NOME`, `--no-capture`, `--authlog FILE`, `--pcap FILE` (analisi offline), `--data CARTELLA`, `--port N`.

## Architettura

```
capture.py (Npcap / AF_PACKET / pcap) -> packets.py -> engine.py -> store.py (SQLite)
authlog.py (log SSH) ------------------------------------^           |
wifi.py, hostscan.py, sysinfo.py -> app.py -> server.py (127.0.0.1) -> web/ (radar, dashboard, audio)
```

Sicurezza: il server ascolta solo su `127.0.0.1`, ogni API richiede un token casuale di sessione, l'header `Host`
è verificato, i dati presi dalla rete sono sempre mostrati come testo e neutralizzati nei CSV.

Dati: `%LOCALAPPDATA%\NetRadarSOC` (Windows), `~/.local/share/netradar-soc` (Linux). Conservazione configurabile.

## Matrice di rilevamento

"Vivo" = verificato con Nmap 7.98 vero contro questo PC (Windows, loopback). "Sint." = verificato con traffico sintetico.

### Riconoscimento affidabile (firma diretta)

| Tecnica | Indizio | Verifica |
|---|---|---|
| SYN scan | SYN senza handshake, finestra 1024-4096 e solo MSS | vivo |
| FIN, NULL, Xmas | flag impossibili in traffico normale | vivo |
| SCTP INIT / COOKIE-ECHO | chunk su molte porte | vivo (INIT), sint. |
| IP Protocol scan | molti protocolli IP diversi | vivo |
| OS fingerprinting | insieme di sonde anomale | vivo |
| NSE (script HTTP) | User-Agent / percorsi Nmap | vivo |
| Autenticazioni SSH fallite, spraying, successo dopo fallimenti | **log di sistema** | sint. |
| Pacchetti malformati | violazione del formato | vivo |

### Riconoscimento probabilistico (soglie, da verificare)

| Tecnica | Limite | Verifica |
|---|---|---|
| Connect scan | simile a un'applicazione che prova molte porte | vivo |
| Maimon, UDP | dipendono dalle risposte del bersaglio | vivo |
| Version detection | certa solo con le sonde caratteristiche | vivo |
| Scansioni orizzontali, lente, intermittenti | soglie su porte/host/tempo | sint. |
| Distribuite, decoy, spoofing | correlazione fra sorgenti | sint. |
| Frammentazione (`-f`) | su loopback Windows arriva solo il primo frammento | vivo (allarme), sint. (ricomposizione) |
| Ping / ARP / host discovery | anche software legittimo lo fa | sint. |
| Tentativi SSH sulla rete | connessioni ripetute, **non** si sa se fallite | sint. |
| SYN/UDP/ICMP flood, DoS/DDoS | dipende dalle soglie | sint. |
| DNS tunneling, NXDOMAIN, beaconing, movimento laterale, esfiltrazione | euristiche; aggiornamenti e backup possono somigliare | sint. |
| ARP spoofing / IP spoofing | cambi di dispositivo e DHCP causano falsi allarmi | sint. |
| Anomalie statistiche e ML (`UNKNOWN ANOMALY`) | dopo il periodo di apprendimento | statistica sint.; ML non valutato su dati reali |

### Indistinguibile dalla sola rete

- ACK scan e Window scan (sono gli stessi pacchetti).
- SYN e Connect scan quando tutte le porte sono chiuse.
- Idle scan: si vede solo l'host "zombie".
- Contenuto e esito di sessioni cifrate (SSH, TLS).
- Traffico fra altri dispositivi su rete switched o Wi-Fi (serve porta mirror/TAP).

## Apprendimento e falsi positivi

- Nei primi 30 minuti si costruisce la baseline; gli eventi statistici e ML restano spenti.
- Il traffico sospetto non entra nella baseline (quarantena di 5 minuti dopo un allarme).
- "Segna falso positivo" sopprime quella combinazione tipo/sorgente/destinazione, ed è annullabile.
- Le soglie cambiano solo a mano; ogni salvataggio è una versione ripristinabile.
- Rischio 0-100 e attendibilità sono **euristici**, non probabilità calibrate.
- L'attività originata da questo PC (anche le tue scansioni Nmap) è registrata come INFORMATION.

## Test e build

```
python -m unittest discover -s tests     # motore, parser, archivio, API, PCAP, log, prestazioni
python tools/nmap_check.py               # Nmap vero contro questo PC
python tools/ui_check.py                 # interfaccia in Edge headless
python build.py deb                      # pacchetto Debian e Ubuntu
python build.py arch slackware           # pacchetti Arch Linux e Slackware
python build.py macos                    # app per macOS (zip, richiede Python 3.9+; mai provata su un Mac)
python build.py exe                      # eseguibile Windows (richiede PyInstaller)
```

Audio: effetti registrati di [Kenney](https://www.kenney.nl) (CC0, in `netradar/web/sfx`), con sintesi WebAudio di riserva.

Schermata di avvio: `netradar/web/splash.png` (immagine fornita dall'autore) con animazioni in CSS.

La pagina **Mappa attacchi** mostra il paese delle sorgenti Internet (database locale, nessuna richiesta in rete). Dati: Natural Earth (pubblico dominio) e [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0); si rigenerano con `tools/geo_build.py`.

Sulla mappa, **Rileva posizione** usa il servizio di posizione del sistema (solo quando lo premi: il browser invia le reti Wi-Fi vicine al suo fornitore); in alternativa si scrivono le coordinate.

La pagina **PC collegati** mostra anche le periferiche del computer (USB, Bluetooth, monitor, dischi, audio).

La pagina **PC collegati** elenca i computer trovati sulla rete e quelli con connessioni aperte verso questo PC.

## Avvisi

In **Impostazioni → Avvisi** si sceglie da quale gravità avvisare, ogni quanto ripetere lo stesso allarme e quali categorie tacere. Agisce solo su finestre e suoni: rilevamento, radar, mappa e archivio restano invariati.

## Dashboard

Un grafico per ciascuno dei 10 attacchi riconosciuti, aggiornato in tempo reale (da 10 minuti a 30 giorni): cliccando un riquadro si apre l'ultimo evento con le contromisure. Non contano le attività informative di questo PC e i falsi positivi.

## Radar

Il quadrante è fisso; i sistemi si trascinano col mouse e la posizione viene ricordata (⟲ torna alla disposizione
automatica, ⏸ ferma la scansione animata). Ogni tipo ha icona e colore propri. Lampeggiano in rosso le sorgenti di
scansioni, attacchi SSH, DoS o anomalie (da LOW in su, ultimi 5 minuti); se la scansione parte da questo PC
lampeggia il centro in arancione.

## Licenza

Codice sotto licenza [MIT](LICENSE). Le parti di terzi mantengono le proprie: geolocalizzazione [IP Geolocation by DB-IP](https://db-ip.com) (CC BY 4.0), confini Natural Earth (pubblico dominio), effetti audio Kenney (CC0).
