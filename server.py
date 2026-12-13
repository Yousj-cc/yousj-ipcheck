#!/usr/bin/env python3
import json,os,re,socket,struct,time,urllib.request,urllib.parse,ipaddress
from http.server import BaseHTTPRequestHandler,ThreadingHTTPServer
ROOT=os.path.dirname(os.path.abspath(__file__))
def fetch(url,timeout=10,data=None,headers=None):
    req=urllib.request.Request(url,data=data,headers=headers or {'User-Agent':'YousjIPCheck/1.0'})
    with urllib.request.urlopen(req,timeout=timeout) as r: return r.read()
def ipinfo(ip):
    q=urllib.parse.quote(ip)
    try:
        d=json.loads(fetch(f'http://ip-api.com/json/{q}?fields=status,country,countryCode,regionName,city,timezone,isp,org,as,proxy,hosting,mobile,query,lat,lon'))
    except Exception as e:
        d={'status':'fail','query':ip,'error':str(e)}
    # scoring
    score=100; reasons=[]
    if d.get('hosting'): score-=26; reasons.append('数据中心 IP')
    if d.get('proxy'): score-=35; reasons.append('代理/VPN 标志')
    if d.get('mobile'): score+=0; reasons.append('移动网络')
    org=(d.get('org') or '')+' '+(d.get('isp') or '')
    if re.search(r'Oracle|Amazon|Google|Microsoft|Azure|Cloudflare|DigitalOcean|Vultr|Linode|Hetzner|Alibaba|Tencent',org,re.I):
        if not d.get('hosting'): score-=20
        reasons.append('云厂商 ASN')
    native = not d.get('hosting') and not d.get('proxy')
    d['score']=max(5,min(100,score)); d['reasons']=reasons; d['native']=native
    d['type']='数据中心' if d.get('hosting') else ('移动网络' if d.get('mobile') else '住宅/商业宽带')
    d['friction']=[max(1,min(10,round((100-d['score'])/10)+ (2 if i in(2,5) else 0))) for i in range(8)]
    return d
DNSBLS=['zen.spamhaus.org','bl.spamcop.net','dnsbl.sorbs.net','b.barracudacentral.org','psbl.surriel.com','dnsbl-1.uceprotect.net']
def blacklist(ip):
    out=[]
    try: rev='.'.join(reversed(ip.split('.')))
    except: return out
    for bl in DNSBLS:
        try:
            socket.gethostbyname(f'{rev}.{bl}'); out.append({'list':bl,'listed':True})
        except Exception: out.append({'list':bl,'listed':False})
    return out
def doh(name,typ):
    u='https://cloudflare-dns.com/dns-query?'+urllib.parse.urlencode({'name':name,'type':typ})
    return json.loads(fetch(u,headers={'accept':'application/dns-json','User-Agent':'YousjIPCheck/1.0'}))
def rdap(q):
    kind='ip' if re.match(r'^[\d.:a-fA-F]+$',q) else 'domain'
    return json.loads(fetch(f'https://rdap.org/{kind}/{urllib.parse.quote(q)}',timeout=15))
class H(BaseHTTPRequestHandler):
    def log_message(self,*a): pass
    def send_json(self,obj,code=200):
        b=json.dumps(obj,ensure_ascii=False).encode()
        self.send_response(code);self.send_header('Content-Type','application/json; charset=utf-8');self.send_header('Content-Length',str(len(b)));self.end_headers();self.wfile.write(b)
    def client_ip(self):
        return (self.headers.get('X-Real-IP') or self.client_address[0]).split(',')[0].strip()
    def do_GET(self):
        u=urllib.parse.urlparse(self.path); p=urllib.parse.parse_qs(u.query)
        try:
            if u.path=='/api/myip': return self.send_json({'ip':self.client_ip()})
            if u.path=='/api/ip': return self.send_json(ipinfo(p.get('ip',[''])[0] or self.client_ip()))
            if u.path=='/api/blacklist': return self.send_json({'ip':p.get('ip',[''])[0],'results':blacklist(p.get('ip',[''])[0])})
            if u.path=='/api/resolve': return self.send_json(doh(p.get('name',[''])[0],p.get('type',['A'])[0]))
            if u.path=='/api/whois': return self.send_json(rdap(p.get('q',[''])[0]))
            if u.path=='/api/headers': return self.send_json({'ip':self.client_ip(),'headers':dict(self.headers)})
            if u.path=='/api/ping':
                b=b'ok';self.send_response(200);self.send_header('Content-Length','2');self.send_header('Cache-Control','no-store');self.end_headers();self.wfile.write(b);return
            if u.path=='/api/speed/down':
                mb=min(200,max(1,int(p.get('mb',['50'])[0]))); total=mb*1024*1024; chunk=b'0'*65536
                self.send_response(200);self.send_header('Content-Type','application/octet-stream');self.send_header('Content-Length',str(total));self.send_header('Cache-Control','no-store');self.end_headers()
                sent=0
                while sent<total:
                    n=min(len(chunk),total-sent);self.wfile.write(chunk[:n]);sent+=n
                return
            # static
            path='/index.html' if u.path in('/','') else u.path
            fp=os.path.normpath(os.path.join(ROOT,path.lstrip('/')))
            if not fp.startswith(ROOT) or not os.path.isfile(fp): return self.send_json({'error':'not found'},404)
            data=open(fp,'rb').read(); ct='text/html; charset=utf-8' if fp.endswith('.html') else 'application/octet-stream'
            self.send_response(200);self.send_header('Content-Type',ct);self.send_header('Content-Length',str(len(data)));self.end_headers();self.wfile.write(data)
        except Exception as e: self.send_json({'error':str(e)},502)
    def do_POST(self):
        u=urllib.parse.urlparse(self.path)
        if u.path=='/api/speed/up':
            n=int(self.headers.get('Content-Length',0)); got=0
            while got<n:
                d=self.rfile.read(min(65536,n-got))
                if not d: break
                got+=len(d)
            return self.send_json({'received':got})
        self.send_json({'error':'not found'},404)
if __name__=='__main__':
    ThreadingHTTPServer(('127.0.0.1',18741),H).serve_forever()
