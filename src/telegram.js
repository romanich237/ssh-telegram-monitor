export const sleep = ms => new Promise(resolve => setTimeout(resolve, ms));
export class Telegram {
  constructor(token, request = fetch) {
    this.token = token; this.request = request; this.blockedUntil = 0;
    this.queue = []; this.running = false; this.nextSend = 0; this.health = {};
  }
  async waitFlood() {
    while (this.blockedUntil > Date.now()) await sleep(this.blockedUntil - Date.now());
  }
  async requestOnce(method, body) {
    let response,result;
    try {
      response = await this.request('https://api.telegram.org/bot' + this.token + '/' + method, {
        method:'POST', ...(body instanceof FormData?{body}:{headers:{'Content-Type':'application/json'},body:JSON.stringify(body)}),
        signal:AbortSignal.timeout(method==='getUpdates'?35000:method==='sendDocument'?20000:10000)
      });
      result=await response.json();
    } catch {
      this.health.lastError='Ошибка сети или ответа Telegram'; throw new Error(this.health.lastError);
    }
    if(result.ok) {this.health.lastOk=Date.now(); this.health.lastError=null; return result.result;}
    const code=result.error_code||response.status;
    const err=new Error('Telegram API: '+code+' ('+method+')');
    err.code=code; err.retryAfter=Number(result.parameters?.retry_after)||0;
    this.health.lastError=err.message;
    if(code===429) this.blockedUntil=Math.max(this.blockedUntil,Date.now()+Math.max(1,err.retryAfter)*1000);
    throw err;
  }
  schedule(method,body,priority,deadline=Infinity) {
    if(method==='getUpdates') return this.waitFlood().then(()=>this.requestOnce(method,body));
    return new Promise((resolve,reject)=>{
      this.queue.push({method,body,priority,deadline,resolve,reject});
      this.pump();
    });
  }
  async pump() {
    if(this.running) return;
    this.running=true;
    try {
      while(this.queue.length) {
        await this.waitFlood();
        if(this.nextSend>Date.now()) await sleep(this.nextSend-Date.now());
        if(this.blockedUntil>Date.now()) continue;
        this.queue.sort((a,b)=>b.priority-a.priority);
        const item=this.queue.shift();
        if(Date.now()>item.deadline){item.reject(new Error('Срок отправки истёк'));continue;}
        try { item.resolve(await this.requestOnce(item.method,item.body)); }
        catch(error) {item.reject(error);}
        // Учитываем общий лимит и ограничиваем скорость сообщений в один чат.
        this.nextSend=Date.now()+(item.method==='sendMessage'||item.method==='sendDocument'?1100:80);
      }
    } finally { this.running=false; if(this.queue.length) this.pump(); }
  }
  async call(method,body={},attempts=4,priority=1,deadline=Infinity) {
    for(let i=0;i<attempts;i++) {
      try {return await this.schedule(method,body,priority,deadline);}
      catch(error) {
        if(i===attempts-1 || (error.code && error.code!==429 && error.code<500)) throw error;
        if(error.code!==429) await sleep(Math.min(30000,1000*2**i));
      }
    }
  }
  send(chat,text,extra={},priority=1,attempts=4,deadline=Infinity) {
    return this.call('sendMessage',{chat_id:chat,text:String(text).slice(0,4000),...extra},attempts,priority,deadline);
  }
  async document(chat,filename,content,mime='text/plain') {
    const form=new FormData();
    form.set('chat_id',String(chat));form.set('document',new Blob([content],{type:mime}),filename);
    return this.call('sendDocument',form,2,2);
  }
}
