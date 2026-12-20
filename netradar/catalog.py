"""Catalogo delle minacce, livelli di gravita' e regole (soglie) configurabili."""

from __future__ import annotations

SEVERITIES = ["NORMAL", "INFORMATION", "LOW", "MEDIUM", "HIGH", "CRITICAL"]
CERTAINTIES = ["certa", "probabile", "possibile"]


def severity_for(risk: int) -> str:
    if risk >= 80:
        return "CRITICAL"
    if risk >= 60:
        return "HIGH"
    if risk >= 40:
        return "MEDIUM"
    if risk >= 20:
        return "LOW"
    return "INFORMATION" if risk > 0 else "NORMAL"


_BLOCK = "Blocca l'IP sorgente sul firewall o sul router e verifica chi e' il dispositivo."
_SCAN = "Verifica che la scansione sia autorizzata; chiudi le porte inutili e limita l'accesso con il firewall."
_SSH = ("Disattiva l'accesso con password (usa chiavi), limita SSH agli IP fidati, "
        "installa fail2ban e controlla gli account.")
_FLOOD = "Attiva SYN cookies e limiti di frequenza; contatta il provider se il traffico arriva da Internet."
_HOST = "Isola l'host, controlla processi e connessioni attive ed esegui una scansione antimalware."

# chiave: (nome, categoria, rischio di base, contromisure)
CATALOG = {
    "scan.syn": ("TCP SYN Scan", "nmap", 48, _SCAN),
    "scan.connect": ("TCP Connect Scan", "nmap", 45, _SCAN),
    "scan.tcp": ("Scansione TCP (SYN o Connect)", "nmap", 40, _SCAN),
    "scan.ack": ("TCP ACK / Window Scan", "nmap", 42, _SCAN),
    "scan.fin": ("TCP FIN Scan", "nmap", 52, _SCAN),
    "scan.null": ("TCP NULL Scan", "nmap", 55, _SCAN),
    "scan.xmas": ("TCP Xmas Scan", "nmap", 55, _SCAN),
    "scan.maimon": ("TCP Maimon Scan", "nmap", 48, _SCAN),
    "scan.udp": ("UDP Scan", "nmap", 40, _SCAN),
    "scan.sctp_init": ("SCTP INIT Scan", "nmap", 45, _SCAN),
    "scan.sctp_cookie": ("SCTP COOKIE-ECHO Scan", "nmap", 48, _SCAN),
    "scan.ipproto": ("IP Protocol Scan", "nmap", 45, _SCAN),
    "scan.arp": ("Host Discovery ARP", "nmap", 22, _SCAN),
    "scan.ping": ("Ping Scan (ICMP)", "nmap", 25, _SCAN),
    "scan.discovery": ("Host Discovery Nmap", "nmap", 30, _SCAN),
    "scan.version": ("Service / Version Detection", "nmap", 50, _SCAN),
    "scan.os": ("OS Fingerprinting", "nmap", 55, _SCAN),
    "scan.nse": ("Nmap Scripting Engine", "nmap", 62, _SCAN),
    "scan.slow": ("Scansione lenta o intermittente", "nmap", 45, _SCAN),
    "scan.distributed": ("Scansione distribuita", "nmap", 60, _BLOCK),
    "scan.decoy": ("Possibile scansione con decoy o spoofing", "nmap", 55, _SCAN),
    "scan.fragment": ("Traffico frammentato sospetto", "nmap", 42, "Filtra i frammenti anomali sul firewall."),
    "ssh.attempts": ("Tentativi di connessione SSH ripetuti", "ssh", 50, _SSH),
    "ssh.distributed": ("Tentativi SSH distribuiti", "ssh", 62, _SSH),
    "ssh.intermittent": ("Tentativi SSH intermittenti", "ssh", 40, _SSH),
    "ssh.nonstandard": ("SSH su porta non standard", "ssh", 12, "Verifica che il servizio sia voluto."),
    "ssh.bruteforce": ("SSH Brute Force (autenticazioni fallite)", "ssh", 68, _SSH),
    "ssh.spraying": ("SSH Password Spraying", "ssh", 70, _SSH),
    "ssh.success_after_failures": ("Accesso SSH riuscito dopo ripetuti fallimenti", "ssh", 88,
                                   "Cambia subito la password, chiudi le sessioni e controlla l'host."),
    "dos.syn": ("SYN Flood", "dos", 70, _FLOOD),
    "dos.udp": ("UDP Flood", "dos", 62, _FLOOD),
    "dos.icmp": ("ICMP Flood", "dos", 55, _FLOOD),
    "dns.tunnel": ("Possibile DNS Tunneling", "anomaly", 55, _HOST),
    "dns.nxdomain": ("Raffica di domini inesistenti (possibile DGA)", "anomaly", 45, _HOST),
    "c2.beacon": ("Connessione periodica sospetta (possibile beaconing)", "anomaly", 32, _HOST),
    "lateral": ("Possibile movimento laterale", "anomaly", 60, _HOST),
    "exfil": ("Possibile esfiltrazione di dati", "anomaly", 58, _HOST),
    "arp.spoof": ("Possibile ARP Spoofing", "anomaly", 72,
                  "Verifica il MAC del router, usa voci ARP statiche o Dynamic ARP Inspection."),
    "arp.change": ("Cambio di MAC per un indirizzo IP", "anomaly", 22,
                   "Se non hai sostituito il dispositivo, controlla indirizzi duplicati e DHCP."),
    "ip.spoof": ("Possibile IP Spoofing", "anomaly", 60, "Attiva i filtri anti-spoofing sul router."),
    "malformed": ("Pacchetti malformati", "anomaly", 28, "Controlla la sorgente; aggiorna firmware e driver."),
    "dest.unusual": ("Connessione verso destinazione insolita", "anomaly", 14, "Verifica quale programma l'ha aperta."),
    "anomaly.volume": ("Volume di traffico incompatibile con la baseline", "anomaly", 34, _HOST),
    "anomaly.connections": ("Apertura anomala di connessioni", "anomaly", 40, _HOST),
    "anomaly.ml": ("UNKNOWN ANOMALY", "anomaly", 30, "Osserva l'host e confronta con le attivita' note."),
    "wifi.open": ("Nuova rete Wi-Fi aperta", "wifi", 25, "Non collegarti senza VPN; verifica che non imiti una rete tua."),
}

DEFAULT_RULES = {
    "vertical_ports": 15,
    "stealth_ports": 4,
    "horizontal_hosts": 12,
    "short_window_s": 60,
    "long_window_s": 3600,
    "arp_hosts": 24,
    "ping_hosts": 10,
    "ssh_ports": [22, 2222],
    "ssh_attempts": 8,
    "auth_failures": 5,
    "syn_flood_pps": 300,
    "udp_flood_pps": 1500,
    "icmp_flood_pps": 150,
    "dns_unique_subdomains": 40,
    "nxdomain_per_minute": 40,
    "beacon_min_events": 8,
    "beacon_max_jitter": 0.08,
    "lateral_hosts": 5,
    "exfil_bytes": 100_000_000,
    "zscore": 6.0,
    "ml_threshold": 0.68,
    "event_merge_s": 300,
    "learning_minutes": 30,
    "trusted_sources": [],
}


def validate_rules(candidate: dict) -> dict:
    """Accetta solo chiavi note con il tipo corretto ed entro limiti ragionevoli."""
    rules = dict(DEFAULT_RULES)
    for key, value in candidate.items():
        default = DEFAULT_RULES.get(key)
        if default is None:
            continue
        if isinstance(default, list):
            if isinstance(value, list) and len(value) <= 256:
                if key == "ssh_ports":
                    rules[key] = [int(v) for v in value if 0 < int(v) < 65536]
                else:
                    rules[key] = [str(v)[:64] for v in value]
            continue
        number = float(value)
        if not 0 < number <= 1e12:
            raise ValueError(f"Valore non valido per {key}")
        rules[key] = number if isinstance(default, float) else max(1, int(number))
    return rules

# I dieci attacchi mostrati nella dashboard: (nome, spiegazione, tipi di evento che vi rientrano).
TOP_ATTACKS = [
    ("Scansione delle porte", "SYN, Connect, FIN, NULL, Xmas, UDP, SCTP, anche lente e distribuite.",
     tuple("scan." + k for k in ("syn", "connect", "tcp", "ack", "fin", "null", "xmas", "maimon", "udp", "sctp_init",
                                 "sctp_cookie", "ipproto", "slow", "distributed", "decoy", "fragment"))),
    ("Ricognizione della rete", "Ping, ARP, rilevamento di sistema operativo e versioni, script Nmap.",
     ("scan.arp", "scan.ping", "scan.discovery", "scan.version", "scan.os", "scan.nse")),
    ("SSH brute force", "Molte password provate su un accesso remoto, anche da più sorgenti.",
     ("ssh.attempts", "ssh.distributed", "ssh.intermittent", "ssh.nonstandard", "ssh.bruteforce", "ssh.success_after_failures")),
    ("Password spraying", "Poche password provate su molti utenti.", ("ssh.spraying",)),
    ("DoS e DDoS", "Flood SYN, UDP e ICMP.", ("dos.syn", "dos.udp", "dos.icmp")),
    ("ARP e IP spoofing", "Chi si finge il router o un altro dispositivo per intercettare.", ("arp.spoof", "arp.change", "ip.spoof")),
    ("DNS tunneling", "Dati o comandi nascosti nelle richieste DNS.", ("dns.tunnel", "dns.nxdomain")),
    ("Server di comando", "Connessioni periodiche tipiche di un malware.", ("c2.beacon", "dest.unusual")),
    ("Movimento laterale", "Il passaggio da un computer agli altri.", ("lateral",)),
    ("Furto di dati", "Grandi volumi in uscita dalla rete.", ("exfil",)),
]
