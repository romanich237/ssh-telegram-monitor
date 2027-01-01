import net from 'node:net';

// IPC с узким набором операций. Нет передачи shell-команд или путей к исполняемым файлам.
export function helperCall(config,operation,args=[]) {
  return new Promise((resolve,reject)=>{
    const client=net.createConnection(config.helperSocket);
    let response='';
    client.setTimeout(15000,()=>client.destroy(new Error('Тайм-аут привилегированной службы')));
    client.on('connect',()=>client.write(JSON.stringify({operation,args})+'\n'));
    client.on('data',chunk=>{
      response+=chunk;
      if(response.length>1024*1024)return client.destroy(new Error('Ответ службы слишком большой'));
      if(!response.includes('\n'))return;
      try{const data=JSON.parse(response);client.destroy();if(data.ok)resolve(data.result);else reject(new Error(data.error||'Операция не выполнена'));}
      catch(error){client.destroy();reject(error);}
    });
    client.on('error',reject);client.on('end',()=>reject(new Error('Служба закрыла соединение')));
  });
}
