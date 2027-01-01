import { matchesIP,normalizeIP } from './ip.js';
const cache=new Map();
const nonPublic=['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4','::/128','::1/128','fc00::/7','fe80::/10','ff00::/8','2001:db8::/32'];
export async function geoInfo(raw) {
  const ip=normalizeIP(raw);
  if(!ip||matchesIP(ip,nonPublic))return '';
  const saved=cache.get(ip);
  if(saved&&saved.expires>Date.now())return saved.value;
  try {
    const r=await fetch('https://ipwho.is/'+encodeURIComponent(ip),{signal:AbortSignal.timeout(3000)}).then(r=>r.json());
    const value=r.success?[r.country,r.city,r.connection?.isp,r.connection?.asn?'AS'+r.connection.asn:''].filter(Boolean).join(', ').slice(0,250):'';
    if(cache.size>=1000)cache.delete(cache.keys().next().value);
    cache.set(ip,{value,expires:Date.now()+3600000});
    return value;
  }catch{return '';}
}
