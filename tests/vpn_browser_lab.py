"""Only inside the disposable two-segment release KVM."""
import os
from contextlib import ExitStack
import wireguard_lab as w
import base64
from contextlib import closing
import hashlib
import json
from pathlib import Path
import socket
import subprocess
import sys
import tempfile
import time
import urllib.request

import websocket

origin = 'https://router.home.arpa:8443'
assert socket.gethostname() == 'b5-step96'
assert subprocess.check_output(['systemd-detect-virt', '--vm'], text=True).strip() == 'kvm'
cert = '/var/lib/stage67-private/lan.crt'
key = subprocess.check_output(['openssl', 'x509', '-in', cert, '-pubkey', '-noout'])
der = subprocess.check_output(['openssl', 'pkey', '-pubin', '-outform', 'DER'], input=key)
spki = base64.b64encode(hashlib.sha256(der).digest()).decode()
password = Path('/var/lib/stage67-private/fixture-admin').read_text()

def wait(call, condition, message, seconds=35):
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        try:
            result = call()
        except (FileNotFoundError, ConnectionError, RuntimeError):
            pass
        else:
            if condition(result):
                return result
        time.sleep(0.2)
    raise RuntimeError(message)

assert not w.ROOT.exists()
with ExitStack() as stack, tempfile.TemporaryDirectory(dir='/dev/shm',prefix='stage67-chromium-', ignore_cleanup_errors=True) as name:
    process = subprocess.Popen(
        ['ip', 'netns', 'exec', 'stage67-lan', 'chromium', '--headless', '--no-sandbox', '--disable-gpu', '--no-first-run',
         '--disable-background-networking', '--remote-debugging-address=127.0.0.1',
         '--remote-debugging-port=0', '--no-proxy-server', f'--ignore-certificate-errors-spki-list={spki}',
         f'--host-resolver-rules=MAP router.home.arpa {sys.argv[1]}',
         f'--user-data-dir={name}', 'about:blank'],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        port_file = Path(name) / 'DevToolsActivePort'
        port = wait(lambda: port_file.read_text().splitlines()[0], str.isdigit, 'No Chromium debugging port')
        targets = json.loads(subprocess.check_output(
            ['ip', 'netns', 'exec', 'stage67-lan', 'curl', '--fail', '--silent',
             f'http://127.0.0.1:{port}/json/list']))
        page = next(target for target in targets if target['type'] == 'page')
        host = stack.enter_context(open('/proc/self/ns/net','rb'))
        # The DevTools TCP endpoint belongs to the isolated LAN namespace.
        with open('/var/run/netns/stage67-lan', 'rb') as ns:
            import ctypes
            libc = ctypes.CDLL(None, use_errno=True)
            assert libc.setns(ns.fileno(), 0) == 0
        with closing(websocket.create_connection(page['webSocketDebuggerUrl'], suppress_origin=True, timeout=30)) as ws:
            assert libc.setns(host.fileno(),0)==0
            requests = iter(range(1, 2000))

            def call(method, **params):
                request_id = next(requests)
                ws.send(json.dumps(dict(id=request_id, method=method, params=params)))
                while True:
                    message = json.loads(ws.recv())
                    if message.get('id') == request_id:
                        if 'error' in message:
                            raise RuntimeError(f'Chromium method failed: {method}')
                        return message['result']

            def js(expression):
                answer = call('Runtime.evaluate', expression=expression, awaitPromise=True, returnByValue=True)
                if 'exceptionDetails' in answer:
                    raise RuntimeError('Chromium evaluation failed')
                return answer['result'].get('value')

            call('Page.navigate', url=origin + '/vpn')
            wait(lambda: js("location.origin === " + json.dumps(origin) +
                            " && document.readyState === 'complete' && !!document.querySelector('#root')"),
                 bool, 'Page did not load from trusted origin')
            wait(lambda: js("fetch('/healthz', {cache:'no-store'}).then(r=>r.ok).catch(()=>false)"),
                 bool, 'Trusted local HTTPS was not ready')
            credentials = json.dumps(json.dumps({'password': password}))
            wait(lambda: js("fetch('/api/auth/login', {method:'POST', headers:{'Content-Type':'application/json'}, body:" +
                            credentials + '}).then(r => r.status).catch(()=>0)'),
                 lambda status: status == 200, 'Browser login failed')
            call('Page.reload', ignoreCache=True)
            def visible(text):
                return js("document.body.innerText.includes("+json.dumps(text)+")")

            def expect(text):
                wait(lambda:visible(text), bool, "missing "+text, 12)

            def click(label):
                script = """(()=>{const b=Array.from(document.querySelectorAll('.vpn-panel button')).find(
                  el=>el.textContent.trim()===%s&&!el.disabled);if(!b)return false;b.click();return true})()"""
                wait(lambda:js(script % json.dumps(label)), bool, "button "+label, 10)

            def fill(field,value):
                locator = ".vpn-panel input"+field
                assert js("""(()=>{const el=document.querySelector(%s);if(!el)return false;
                    el.value=%s;el.dispatchEvent(new Event('input',{bubbles:true}));return true})()"""
                    % (json.dumps(locator),json.dumps(value)))

            def submit(values,button):
                for key,val in values.items():
                    fill("[name="+key+"]",val)
                click(button)

            expect("Reload VPN status")
            click("Reload VPN status")
            expect("Set up server")
            expect("No outbound profile.")
            submit(w.SERVER,"Review server")
            click("Save server")
            expect("Review peer")
            submit({k:w.ONE[k] for k in ("name","allowed_ip","target")},"Review peer")
            click("Create peer")
            expect("Export peer")
            assert not w.call("status")["active"]
            print("PASS 109 desktop server and peer read-back, server stopped")
            private=json.loads((w.ROOT/"active").read_text())
            secrets=[s.encode() for s in [private["Key"],*private["Secrets"].values()]]
            body=dict(revision=private["Revision"],name="one")

            def post(action,values):
                return js("""fetch('/api/vpn/%s',{method:'POST',headers:{'Content-Type':'application/json'},
                    body:%s}).then(async r=>[r.status,r.headers.get('Cache-Control'),
                    r.ok&&'%s'==='confirm'?(await r.json()).ticket:''])"""
                    %(action,json.dumps(json.dumps(values)),action))

            assert post("export",body)[0]==400
            body["confirm_secret"]=True
            assert post("qr",body)[0]==403
            assert post("confirm",dict(body,format="qr",password="invalid-attempt"))[0]==403
            code,cache,ticket=post("confirm",dict(body,format="qr",password=password))
            assert code==200 and cache=="no-store" and ticket
            grant=dict(body,ticket=ticket)
            assert post("qr",grant)[:2]==[200,"no-store"]
            assert post("qr",grant)[0]==403
            print("PASS 109 missing confirmation, wrong password and ticket replay denied")
            downloads=Path(name)/"transfer"
            downloads.mkdir(mode=0o700)
            call("Browser.setDownloadBehavior",behavior="allow",downloadPath=str(downloads))
            click("Export peer")
            expect("Download once")
            fill("[type=password]",password)
            click("Download once")
            path=downloads/"one.conf"
            wait(path.exists,bool,"download failed",12)
            profile=path.read_bytes()
            path.unlink()
            assert secrets[1] in profile and secrets[0] not in profile
            call("Emulation.setDeviceMetricsOverride",width=360,height=780,deviceScaleFactor=2,mobile=True)
            call("Emulation.setTouchEmulationEnabled",enabled=True,maxTouchPoints=5)
            assert js("navigator.maxTouchPoints===5")
            click("Export peer")
            expect("Show QR for 30 seconds")
            fill("[type=password]",password)
            click("Show QR for 30 seconds")
            wait(lambda:js("!!document.querySelector('.vpn-panel canvas:not([hidden])')"),bool,"QR missing",12)
            png=base64.b64decode(js("document.querySelector('.vpn-panel canvas').toDataURL().split(',')[1]"))
            assert subprocess.check_output(["zbarimg","-q","--raw","-"],input=png,
                       stderr=subprocess.DEVNULL).rstrip()==profile.rstrip()
            assert js("document.documentElement.scrollWidth <= window.innerWidth+1")
            js("window.dispatchEvent(new PageTransitionEvent('pagehide'))")
            wait(lambda:js("!document.querySelector('.vpn-panel canvas')"),bool,"retained QR")
            print("PASS 109 touch emulation 360 px, download equals decoded QR, pagehide cleared")
            assert w.change("enable")["active"]
            w.wire(stack,"s109a",profile)
            w.ping("s109a",w.ONE["target"],True)
            click("Reload VPN status")
            expect("Incoming connections · Running")
            w.run("ip","-4","route","del","10.73.0.0/24","dev","b5wgs","table","24224")
            click("Reload VPN status")
            expect("Needs review")
            assert js("Array.from(document.querySelectorAll('.vpn-panel button')).find(b=>b.textContent==='Export peer').disabled")
            w.change("disable")
            click("Reload VPN status")
            expect("Incoming connections · Stopped")
            click("Revoke peer")
            click("Confirm revocation")
            expect("No peers yet.")
            assert not w.call("status")["peers"]
            w.change("export",name="one",confirm_secret=True,reject=True)
            print("PASS 109 downloaded profile imported, kernel handshake, stale, revoke")
            page=js("JSON.stringify([document.documentElement.outerHTML,localStorage,sessionStorage,location.href,history.state])").encode()
            assert not any(key in page for key in secrets)
            assert not js("caches.keys().then(k=>k.length)")
            w.backup_check(secrets)
            call('Page.navigate', url=origin + '/lan')
            wait(lambda: js("!!document.querySelector('[data-external-ap]')"), bool, "External AP")
            js("""(()=>{const ap=document.querySelector('[data-external-ap]');
                ap.open=true; ap.querySelector('button').click()})()""")
            expect("Unfiltered LAN.")
            for mode, message in (("access", "The entered values match"), ("trunk", "Mismatch.")):
                js("""(()=>{const sel=document.querySelector('[data-external-ap] fieldset select');
                    sel.value='%s';sel.dispatchEvent(new Event('change',{bubbles:true}))})()""" % mode)
                expect(message)
            print("PASS 116 Chromium unfiltered AP access and rejected trunk")
            wait(lambda: js("""(()=>{const opt=document.querySelector('option[value="udp"]');
                if(!opt || opt.parentElement.disabled)return false;
                const sel=opt.parentElement;
                sel.value="udp";sel.dispatchEvent(new Event('change',{bubbles:true}));
                return !!sel.form.querySelector('option[value="secondary"]')})()"""),
                bool, "LAN DNS controls")
            assert js("""(()=>{const sel=document.querySelector('option[value="doh"]').parentElement;
                sel.value="doh";sel.dispatchEvent(new Event('change',{bubbles:true}));
                return sel.form.querySelector('option[value="plaintext"]').parentElement.value==="closed"
                    && !!sel.form.querySelector('input[required]')})()""")
            assert js("""document.querySelector('option[value="doh"]').closest("form")
                         .querySelectorAll('textarea').length===2""")
            assert js("""(()=>{const form=document.querySelector('option[value="doh"]').closest("form");
                const filter=form.querySelector('fieldset input[type=checkbox]');
                if(!filter)return false;
                filter.click();return form.querySelectorAll('fieldset textarea').length===3})()""")
            print("PASS Chromium DNS filter, DoH closed, split rules and explicit fallback selector")
            call('Page.navigate', url=origin + '/internet')
            wait(lambda: js("""document.querySelectorAll('section[aria-label="SQM"] input[type=number]').length===3"""),
                 bool, "SQM controls")
            assert js("""Array.from(document.querySelectorAll('section[aria-label="SQM"] input[type=number]'))
                         .every(el=>el.value==="" && el.required)""")
            print("PASS Chromium SQM, no automatic rate")
            assert js("""(()=>{const root=document.querySelector('section[aria-label="SQM"]');
                const mode=root.querySelector('select');mode.value='fq_codel';
                mode.dispatchEvent(new Event('change',{bubbles:true}));
                const add=root.querySelector('form button[type=button]');
                if(!add)return false;add.click();return true})()""")
            wait(lambda: js("""document.querySelectorAll('section[aria-label="SQM"] input[type=number]').length===5"""),
                 bool, "client limits")
            assert js("""(()=>{const root=document.querySelector('section[aria-label="SQM"]');
                return root.querySelectorAll('select')[1].options.length===3 &&
                root.querySelector('input[maxlength="17"]').required})()""")
            print("PASS 115 Chromium opt-in client controls, MAC and three priority choices")
    finally:
        process.terminate()
        try:
            process.wait(timeout=10)
        except subprocess.TimeoutExpired:
            process.kill()
            process.wait(timeout=10)
        if w.ROOT.exists():
            st=w.call("status")
            if st["active"] or st["stale"]:
                w.change("disable")
            w.ROOT.rename(Path("/root")/("vpn-109-"+str(os.getpid())))
    for item in Path(name).rglob("*"):
        if not item.is_symlink() and item.is_file() and item.stat().st_size<32*1024*1024:
            assert not any(k in item.read_bytes() for k in secrets)
    print("PASS 109 no private keys in browser profile, storage, journal or ordinary backup")
