import { isIP } from 'node:net';

// Приводим IPv4 и IPv6 к единому представлению для правил и счётчиков.
export function ipValue(raw) {
  const ip=String(raw).toLowerCase();
  const version=isIP(ip);
  if(version===4) return {version,bits:32,value:ip.split('.').reduce((n,x)=>(n<<8n)+BigInt(x),0n),text:ip};
  if(version!==6 || ip.includes('%')) return null;
  let normalized=ip;
  if(normalized.includes('.')) {
    const end=normalized.lastIndexOf(':'); const v=ipValue(normalized.slice(end+1));
    normalized=normalized.slice(0,end+1)+(v.value>>16n).toString(16)+':'+(v.value&65535n).toString(16);
  }
  const [left,right]=normalized.split('::');
  const a=left?left.split(':'):[], b=right?right.split(':'):[];
  const parts=normalized.includes('::')?[...a,...Array(8-a.length-b.length).fill('0'),...b]:a;
  const value=parts.reduce((n,x)=>(n<<16n)+BigInt('0x'+x),0n);
  if(value>>32n===65535n) {
    const v=value&0xffffffffn;
    return {version:4,bits:32,value:v,text:[24n,16n,8n,0n].map(n=>Number((v>>n)&255n)).join('.')};
  }
  return {version:6,bits:128,value,text:new URL('http://['+parts.join(':')+']/').hostname.slice(1,-1)};
}
export function normalizeIP(ip) {return ipValue(ip)?.text||null;}
export function parseRule(rule) {
  const [ip,prefix,...rest]=String(rule).split('/');
  const value=ipValue(ip);
  if(!value||rest.length||prefix!==undefined&&!/^\d+$/.test(prefix)) return null;
  const length=prefix===undefined?value.bits:Number(prefix);
  if(length<0||length>value.bits) return null;
  return {...value,length};
}
export function matchesIP(ip, rules=[]) {
  const address=ipValue(ip); if(!address) return false;
  return rules.some(rule=>{
    const r=parseRule(rule); if(!r||address.version!==r.version) return false;
    const shift=BigInt(r.bits-r.length);
    return (address.value>>shift)===(r.value>>shift);
  });
}
