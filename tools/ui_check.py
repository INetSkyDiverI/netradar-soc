"""Verifica dell'interfaccia in Edge headless con screenshot (serve: pip install websocket-client)."""
import tempfile
import base64, json, os, shutil, subprocess, sys, time, urllib.request
import websocket

SOC = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EDGE = r"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe"
NMAP = r"C:\Program Files (x86)\Nmap\nmap.exe"
HERE = tempfile.mkdtemp(prefix="netradar-check-")
print("File di prova in", HERE)
stamp = int(time.time())
data, profile = os.path.join(HERE, f"ui-{stamp}"), os.path.join(HERE, f"edge-{stamp}")
exe = sys.argv[1] if len(sys.argv) > 1 else ""
command = [exe] if exe else [sys.executable, "-m", "netradar"]
engine = subprocess.Popen(command + ["--no-browser", "--data", data], cwd=SOC if not exe else HERE,
                          env=dict(os.environ, PYTHONDONTWRITEBYTECODE="1"), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
edge = None
opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
errors = []
try:
    for _ in range(150):
        time.sleep(0.2)
        if os.path.exists(os.path.join(data, "instance.json")):
            break
    info = json.load(open(os.path.join(data, "instance.json")))
    url = f"http://127.0.0.1:{info['port']}/#{info['token']}"
    edge = subprocess.Popen([EDGE, "--headless=new", "--remote-debugging-port=9333", "--remote-allow-origins=*",
                             f"--user-data-dir={profile}", "--window-size=1600,900", "--autoplay-policy=no-user-gesture-required",
                             "--no-first-run", "about:blank"], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    for _ in range(100):
        time.sleep(0.2)
        try:
            tabs = json.loads(opener.open("http://127.0.0.1:9333/json", timeout=2).read())
            page = next(t for t in tabs if t["type"] == "page")
            break
        except (OSError, StopIteration):
            continue
    ws = websocket.create_connection(page["webSocketDebuggerUrl"], timeout=30, http_proxy_host=None)
    counter = [0]

    def cdp(method, **params):
        counter[0] += 1
        ws.send(json.dumps({"id": counter[0], "method": method, "params": params}))
        while True:
            message = json.loads(ws.recv())
            if message.get("method") == "Runtime.exceptionThrown":
                d = message["params"]["exceptionDetails"]
                errors.append(f"{d.get('url', '')}:{d.get('lineNumber')} {d.get('exception', {}).get('description', d.get('text'))}"[:300])
            elif message.get("method") == "Log.entryAdded" and message["params"]["entry"]["level"] == "error":
                errors.append(message["params"]["entry"]["text"][:200] + " " + message["params"]["entry"].get("url", ""))
            if message.get("id") == counter[0]:
                return message.get("result", {})

    def js(expression):
        r = cdp("Runtime.evaluate", expression=expression, returnByValue=True, awaitPromise=True)
        if "exceptionDetails" in r:
            errors.append("eval: " + str(r["exceptionDetails"].get("exception", {}).get("description"))[:300])
        return r.get("result", {}).get("value")

    def shot(name):
        png = cdp("Page.captureScreenshot", format="png")["data"]
        with open(os.path.join(HERE, name + ".png"), "wb") as f:
            f.write(base64.b64decode(png))

    for domain in ("Runtime", "Log", "Page"):
        cdp(domain + ".enable")
    cdp("Page.navigate", url=url)
    time.sleep(4.5)
    shot("intro")
    print("immagine di avvio:", js("(()=>{const i=document.querySelector('#boot img');return i.complete+' '+i.naturalWidth})()"))
    time.sleep(9)
    js("window.realToast = toast; toast = () => {}")
    print("intro chiusa:", js("document.getElementById('boot').classList.contains('done')"))
    print("intervallo proposto:", js("document.getElementById('range').value"))
    js("document.getElementById('range').value='192.168.1.1 192.168.1.10'; document.getElementById('start').click()")
    time.sleep(12)
    subprocess.run([NMAP, "-n", "-Pn", "-sS", "-sX", "-p", "1-10", "127.0.0.1"], capture_output=True, timeout=30) if False else None
    subprocess.run([NMAP, "-n", "-Pn", "-sX", "-p", "1-100", "127.0.0.1"], capture_output=True, timeout=30)
    time.sleep(4)
    print("dispositivi:", js("JSON.stringify(state.hosts.map(h=>[h.ip,h.type,h.latency]))"))
    print("eventi:", js("JSON.stringify(state.events.map(e=>[e.name,e.severity,e.src]))"))
    print("audio:", js("Object.keys(Sound.LIBRARY).forEach(k=>Sound.play(k,{preview:true})); Object.keys(Sound.LIBRARY).length"))
    time.sleep(1)
    shot("radar")
    print("fps:", js("new Promise(r=>{let n=0;const s=performance.now();function f(t){n++; t-s<2000?requestAnimationFrame(f):r(Math.round(n/((t-s)/1000)))} requestAnimationFrame(f)})"))
    for name in ("map", "pcs", "dashboard", "events", "devices", "problems", "wifi", "wifiFree", "settings", "about"):
        js(f"showPage('{name}')")
        time.sleep(2.5 if name.startswith("wifi") or name == "dashboard" else 1.2)
        shot(name)
    js("showPage('map')")
    time.sleep(1.5)
    box = json.loads(js("JSON.stringify(document.getElementById('worldmap').getBoundingClientRect())"))
    cx, cy = box["x"] + box["width"] / 2, box["y"] + box["height"] / 3
    for _ in range(5):
        cdp("Input.dispatchMouseEvent", type="mouseWheel", x=cx, y=cy, deltaX=0, deltaY=-200)
    time.sleep(1)
    zoomed = js("worldMap.zoom")
    before = js("JSON.stringify(worldMap.pan)")
    for kind, x in (("mousePressed", cx), ("mouseMoved", cx - 160), ("mouseReleased", cx - 160)):
        cdp("Input.dispatchMouseEvent", type=kind, x=x, y=cy, button="left", buttons=0 if kind == "mouseReleased" else 1, clickCount=1)
    time.sleep(1)
    shot("map_zoom")
    after = js("JSON.stringify(worldMap.pan)")
    js("document.getElementById('mapReset').click()")
    print("zoom mappa:", round(zoomed, 2), "| trascinata:", before != after, "| dopo azzera:", js("worldMap.zoom"))
    js("""(() => { window.realApi = api;
      const e = {id:'x', src:'8.8.8.8', dst:'192.168.1.10', source:'live', name:'TCP SYN Scan', severity:'HIGH', first_seen:Date.now()/1000-60, last_seen:Date.now()/1000,
        packets:100, risk:70, ports:[22,80,443], proto:'TCP', dport:443, sport:50000, certainty:'alta', count:3, reason:'Esempio di prova', evidence:['100 SYN'], mitigation:'Bloccare la sorgente'};
      api = async path => path.startsWith('/api/events') ? [e] : path.startsWith('/api/attackmap') ? {home:'IT', local:0, unknown:0, scans:[], now:Date.now()/1000,
        countries:[{code:'US', events:1, severity:'HIGH', ips:[{ip:'8.8.8.8', events:1, severity:'HIGH', names:['TCP SYN Scan'], last_seen:e.last_seen}]}]} : window.realApi(path);
      mapAt = 0; showPage('map'); })()""")
    time.sleep(2)
    spot = json.loads(js("(()=>{const b=worldMap.canvas.getBoundingClientRect(),p=worldMap.xy(...worldMap.byCode.get('US').p);return JSON.stringify([p[0]+b.left,p[1]+b.top])})()"))
    for kind in ("mousePressed", "mouseReleased"):
        cdp("Input.dispatchMouseEvent", type=kind, x=spot[0], y=spot[1], button="left", buttons=0 if kind == "mouseReleased" else 1, clickCount=1)
    time.sleep(1.5)
    print("modale attaccante:", js("document.getElementById('attacker').open"))
    shot("attacker")
    js("document.querySelector('#attacker [data-close]').click(); api = window.realApi")
    subprocess.run(["nmap", "-n", "-Pn", "-sS", "-p", "1-100", "127.0.0.1"], capture_output=True, timeout=60)
    time.sleep(3)
    js("mapAt = 0; worldMap.holdUntil = 0; showPage('map')")
    time.sleep(2)
    print("scansioni sulla mappa:", js("worldMap.scans.size"), "| in elenco:", js("document.querySelectorAll('#mapScans li[data-event]').length"))
    shot("map_scan")
    print("riquadro:", js("(()=>{const n=()=>document.querySelectorAll('#mapLive li[data-event]').length, b=a=>document.querySelector('#mapLive [data-live='+a+']').click(), r=[n()]; b('min'); r.push(n()); b('min'); r.push(n()); b('close'); r.push(n()); return r.join(' ')})()"))
    js("closed.clear(); renderLive()")
    js("toast = window.realToast; toast('<b>TCP SYN Scan</b><br>192.168.1.3 → 192.168.1.10', 'HIGH', () => {}); toast('Regole salvate.')")
    time.sleep(1)
    print("finestra messaggi:", js("$('msg').open && $('msg').querySelectorAll('li').length >= 2"))
    shot("msg")
    js("$('msg').close(); toast = () => {}")
    # clic vero del mouse sul pulsante: e' un gesto dell'utente a tutti gli effetti
    bx, by = json.loads(js("(()=>{$('mapFull').scrollIntoView({block:'center'});const b=$('mapFull').getBoundingClientRect();return JSON.stringify([b.x+b.width/2,b.y+b.height/2])})()"))
    for kind in ("mousePressed", "mouseReleased"):
        cdp("Input.dispatchMouseEvent", type=kind, x=bx, y=by, button="left", buttons=0 if kind == "mouseReleased" else 1, clickCount=1)
    time.sleep(2)
    print("mappa a tutto schermo:", js("!!document.fullscreenElement && [worldMap.width, worldMap.height, innerWidth, innerHeight].join('x')"))
    if not js("!!document.fullscreenElement"):      # il browser senza finestra non concede lo schermo intero: si prova il solo aspetto
        js("""(() => { const m = $('worldmap').parentElement; m.style.cssText = 'position:fixed;inset:0;width:100vw;height:100vh;z-index:99;border:0;border-radius:0;background:#040b16';
              setTimeout(() => worldMap.reset(), 200); })()""")
        time.sleep(1.5)
    shot("map_full")
    js("$('worldmap').parentElement.style.cssText = ''")
    cdp("Runtime.evaluate", expression="$('mapFull').click()", userGesture=True)
    time.sleep(1)
    print("mappa sull'attacco: zoom", js("worldMap.zoom.toFixed(2)"))
    js("$('mapCoords').value='40.85, 14.27'; $('mapCoords').dispatchEvent(new KeyboardEvent('keydown',{key:'Enter'}))")
    time.sleep(2)
    print("posizione scelta:", js("JSON.stringify(worldMap.homePos)"), js("worldMap.home"), "| pulsante togli visibile:", js("!$('mapPickClear').hidden"))
    js("document.querySelector('#mapScans li[data-event]').click()")
    time.sleep(2)
    print("scheda indirizzo:", js("$('attacker').open && !!$('attacker').querySelector('.ip-cards')"))
    shot("ip_modal")
    js("$('attacker').querySelector('[data-event]').click()")
    time.sleep(2)
    print("spiegazione semplice:", js("$('drawer').textContent.includes('In parole semplici')"))
    js("closeDrawer()")
    js("showPage('pcs')")
    time.sleep(5)
    print("periferiche:", js("document.getElementById('devStatus').textContent"), "| riquadri:", js("document.querySelectorAll('.devcard').length"))
    shot("pcs")
    print("campioni audio:", js("(async()=>{const x=new AudioContext(),t=await (await fetch('/audio.js')).text(),n=[...new Set([...t.matchAll(/\\[\"([A-Za-z]+_\\d{3}|[A-Za-z_]+_\\d{3})\",/g)].map(m=>m[1]))];let ok=0;for(const k of n){try{await x.decodeAudioData(await (await fetch('/sfx/'+k+'.ogg')).arrayBuffer());ok++}catch(e){}}return ok+' su '+n.length})()"))
    js("showPage('dashboard')")
    time.sleep(2.5)
    shot("dashboard_demo")
    js("showPage('radar')")
    time.sleep(1)
    def mouse(kind, x, y):
        cdp("Input.dispatchMouseEvent", type=kind, x=x, y=y, button="left", buttons=0 if kind == "mouseReleased" else 1, clickCount=1)
    js("closeDrawer(); $('msg').close()")
    for _ in range(20):
        if js("radar.contacts.size"): break
        time.sleep(1)
    def where():
        return json.loads(js("(()=>{const c=radar.contacts.values().next().value,b=radar.canvas.getBoundingClientRect(),p=radar.position(c);return JSON.stringify([c.id,p[0]+b.left,p[1]+b.top,radar.center])})()"))
    ident, x, y, center = where()
    mouse("mousePressed", x, y); mouse("mouseMoved", x + 150, y + 90); mouse("mouseReleased", x + 150, y + 90)
    mouse("mousePressed", 200, 700); mouse("mouseMoved", 400, 500); mouse("mouseReleased", 400, 500)
    time.sleep(2)
    after = where()
    print("trascinato di:", round(after[1] - x), round(after[2] - y), "| centro fermo:", after[3] == center,
          "| salvato:", js(f"JSON.stringify(state.settings.positions['{ident}'])"))
    js("showPage('events')")
    time.sleep(1)
    js("document.querySelector('#eventTable tr[data-id]')?.click()")
    time.sleep(1.5)
    shot("drawer")
    print("drawer:", js("document.getElementById('drawer').innerText.slice(0,200)"))
    js("closeDrawer(); showPage('radar')")
    # Solo resa grafica: minacce finte iniettate nella pagina, mai nel motore o nell'archivio.
    js("""const ev=(id,sev,src)=>({id,severity:sev,src,dst:'192.168.1.10',name:'TEST',category:'nmap',last_seen:Date.now()/1000,risk:90});
          const list=[ev('a','CRITICAL','203.0.113.7'), ev('b','HIGH','198.51.100.4'), ev('c','MEDIUM','192.168.1.1')];
          const demo=['Windows','Linux/Unix','Apple','Android','Web TV','Stampante','Telecamera','IoT','Smartphone'].map((t,i)=>({ip:'192.168.1.'+(30+i*24),name:'prova-'+i,type:t,latency:(i%4)*8,ports:[],mac:'',vendor:'',confidence:90,evidence:''}));
          state.hosts.push(...demo);
          radar.update(state.hosts, list, [], ['192.168.1.10']); list.forEach(e=>radar.alert(e));""")
    time.sleep(0.6)
    shot("radar_alert")
    cdp("Emulation.setDeviceMetricsOverride", width=1000, height=760, deviceScaleFactor=1, mobile=False)
    time.sleep(1.5)
    shot("small")
    js("api('/api/shutdown', {})")
    engine.wait(25)
finally:
    print("ERRORI JS:", errors)
    try:
        cdp("Browser.close")        # chiude tutto il browser di prova, non solo il processo iniziale
    except Exception:
        pass
    for proc in (edge, engine):
        if proc and proc.poll() is None:
            proc.terminate()
    log = os.path.join(data, "netradar.log")
    print("LOG:", open(log, encoding="utf-8").read()[-1500:] if os.path.exists(log) else "")
    print("exit motore", engine.returncode)
    time.sleep(2)
    for folder in (profile, data):                        # restano solo le schermate
        shutil.rmtree(folder, ignore_errors=True)
