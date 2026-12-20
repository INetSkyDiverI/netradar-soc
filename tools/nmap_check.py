"""Verifica dal vivo: avvia il motore e lancia Nmap contro questo PC (serve Nmap e Npcap). Uso: python tools/nmap_check.py [127.0.0.1]"""
import tempfile
import json, os, subprocess, sys, time, urllib.request

SOC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
NMAP = r"C:\Program Files (x86)\Nmap\nmap.exe"
HERE = tempfile.mkdtemp(prefix="netradar-check-")
print("File di prova in", HERE)
data = os.path.join(HERE, "e2e-%d" % int(time.time()))
target = sys.argv[1] if len(sys.argv) > 1 else "127.0.0.1"
engine = subprocess.Popen([sys.executable, "-m", "netradar", "--no-browser", "--data", data], cwd=SOC,
                          env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
try:
    for _ in range(100):
        time.sleep(0.2)
        if os.path.exists(os.path.join(data, "instance.json")):
            break
    info = json.load(open(os.path.join(data, "instance.json")))

    def api(path, body=None):
        req = urllib.request.Request(f"http://127.0.0.1:{info['port']}{path}", headers={"X-Token": info["token"]},
                                     data=None if body is None else json.dumps(body).encode())
        with opener.open(req, timeout=15) as r:
            return json.loads(r.read())

    time.sleep(15)
    state = api("/api/state")
    print("SENSORI:", [(s["name"], s["state"], s["received"], s["error"][:60]) for s in state["sensors"]])
    print("EVENTI DI FONDO prima delle scansioni:", [(e["name"], e["src"], e["dst"]) for e in api("/api/events")])
    scans = [("-sS", ["-sS", "-p", "1-200"]), ("-sT", ["-sT", "-p", "1-200"]), ("-sF", ["-sF", "-p", "1-100"]),
             ("-sN", ["-sN", "-p", "1-100"]), ("-sX", ["-sX", "-p", "1-100"]), ("-sM", ["-sM", "-p", "1-100"]),
             ("-sA", ["-sA", "-p", "1-100"]), ("-sU", ["-sU", "-p", "1-100"]), ("-sV", ["-sS", "-sV", "-p", "135,445,%d" % info["port"]]),
             ("-O", ["-sS", "-O", "-p", "135,445,1"]), ("-sC", ["-sS", "--script", "http-title,smb-protocols", "-p", "80,445,5357"]),
             ("-f", ["-sS", "-f", "-p", "200-300"]), ("-sO", ["-sO"]), ("-sY", ["-sY", "-p", "1-100"])]
    for label, options in scans:
        start = time.time()
        try:
            r = subprocess.run([NMAP, "-n", "-Pn", "--max-retries", "1", "--host-timeout", "25s", *options, target],
                               capture_output=True, text=True, timeout=45)
            note = "" if r.returncode == 0 else (r.stderr.strip().splitlines() or ["?"])[0][:80]
        except subprocess.TimeoutExpired:
            note = "timeout"
        time.sleep(2.5)
        fresh = [e for e in api("/api/events") if e["last_seen"] >= start - 0.5]
        print(f"{label:4} {time.time() - start:5.1f}s {note} -> " + (", ".join(sorted(f"{e['name']}[{e['certainty']}]" for e in fresh)) or "NULLA"))
    st = api("/api/state")
    print("STAT:", st["stats"])
    api("/api/shutdown", {})
    engine.wait(20)
finally:
    if engine.poll() is None:
        engine.terminate()
    err = engine.stderr.read().decode(errors="replace")
    log = os.path.join(data, "netradar.log")
    print("STDERR:", err[-1500:])
    print("LOG:", open(log, encoding="utf-8").read()[-2000:] if os.path.exists(log) else "")
    print("exit", engine.returncode)
