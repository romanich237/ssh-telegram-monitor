import { createHash } from 'node:crypto';
import { matchesIP,normalizeIP } from './ip.js';

const cache=new Map(),pending=new Map(),cooldowns=new Map();
const nonPublic=['0.0.0.0/8','10.0.0.0/8','100.64.0.0/10','127.0.0.0/8','169.254.0.0/16','172.16.0.0/12','192.0.0.0/24','192.0.2.0/24','192.168.0.0/16','198.18.0.0/15','198.51.100.0/24','203.0.113.0/24','224.0.0.0/4','240.0.0.0/4','::/128','::1/128','fc00::/7','fe80::/10','ff00::/8','2001:db8::/32'];
const safe=value=>typeof value==='string'?value.replace(/[\u0000-\u001f\u007f]+/g,' ').trim().slice(0,120):'';
const asn=value=>typeof value==='number'&&Number.isSafeInteger(value)&&value>=0?'AS'+value:/^AS\d+$/i.test(String(value))?String(value).toUpperCase():/^\d+$/.test(String(value))?'AS'+value:'';

function formatIPinfo(data,mode,location) {
  if(!data||typeof data!=='object'||data.error||data.bogon)return '';
  let fields=[];
  if(mode==='core') {
    if(location)fields.push(data.geo?.country,data.geo?.region,data.geo?.city);
    fields.push(asn(data.asn?.asn),data.asn?.name);
  } else if(mode==='legacy') {
    if(location)fields.push(data.country,data.region,data.city);
    fields.push(data.org);
  } else {
    if(location)fields.push(data.country||data.country_code);
    fields.push(asn(data.asn),data.as_name);
  }
  const value=[...new Set(fields.map(safe).filter(Boolean))].join(', ').slice(0,250);
  return value?value+' · IPinfo (https://ipinfo.io/)':'';
}
function put(key,value,ttl) {
  if(cache.size>=1000&&!cache.has(key))cache.delete(cache.keys().next().value);
  cache.set(key,{value,expires:Date.now()+ttl});
}

// Пустой токен никогда не инициирует запросы IPinfo. Старый ipwho.is остаётся явным opt-in.
async function lookup(raw,config={},request=fetch) {
  const token=String(config.ipinfoToken||'').trim();
  const provider=token?'ipinfo':config.geoIP?'ipwho':'';
  if(!provider)return {};
  const ip=normalizeIP(raw);
  if(!ip||matchesIP(ip,nonPublic))return {};
  const mode=config.ipinfoMode||'lite',location=config.ipinfoShowLocation!==false;
  const providerKey=provider==='ipinfo'?'ipinfo:'+mode+':'+createHash('sha256').update(token).digest('hex'):'ipwho';
  const key=providerKey+':'+location+':'+ip;
  const saved=cache.get(key);
  if(saved&&saved.expires>Date.now())return saved.value;
  if((cooldowns.get(providerKey)||0)>Date.now())return {};
  if(pending.has(key))return pending.get(key);
  const task=(async()=>{
    try {
      // Не логируем URI с токеном и не следуем перенаправлениям.
      const url=provider==='ipinfo'?new URL(mode==='legacy'?'https://ipinfo.io/'+encodeURIComponent(ip)+'/json':'https://api.ipinfo.io/'+(mode==='core'?'lookup':'lite')+'/'+encodeURIComponent(ip)):new URL('https://ipwho.is/'+encodeURIComponent(ip));
      if(provider==='ipinfo')url.searchParams.set('token',token);
      const response=await request(url.href,{signal:AbortSignal.timeout(3000),redirect:'error',headers:{Accept:'application/json'}});
      if(!response.ok) {
        if([401,403,429].includes(response.status)) {
          const raw=response.headers?.get?.('retry-after');
          const retry=raw&&/^\d+$/.test(raw)?Number(raw)*1000:raw?Date.parse(raw)-Date.now():60000;
          cooldowns.set(providerKey,Date.now()+Math.max(30000,Math.min(3600000,Number.isFinite(retry)?retry:60000)));
        }
        put(key,{},30000);return {};
      }
      const data=await response.json();
      const value=provider==='ipinfo'?formatIPinfo(data,mode,location):data?.success?[data.country,data.city,data.connection?.isp,asn(data.connection?.asn)].map(safe).filter(Boolean).join(', ').slice(0,250):'';
      const details={text:value};
      if(provider==='ipinfo'&&value) {
        const network=mode==='core'?data.asn:mode==='legacy'?{}:data;
        const org=mode==='legacy'?safe(data.org):'';
        details.country=location?safe(mode==='core'?data.geo?.country:mode==='lite'?data.country_code||data.country:data.country):'';
        details.asn=mode==='legacy'?asn(org.split(' ')[0]):asn(network?.asn);
        details.provider=mode==='legacy'?org.replace(/^AS\d+\s*/,''):safe(mode==='core'?network?.name:network?.as_name);
      }
      put(key,details,value?3600000:30000);return details;
    } catch {put(key,{},30000);return {};}
  })();
  pending.set(key,task);
  try{return await task;}finally{pending.delete(key);}
}

export async function geoInfo(raw,config={},request=fetch) {return (await lookup(raw,config,request)).text||'';}
export async function geoDetails(raw,config={},request=fetch) {return lookup(raw,config,request);}
