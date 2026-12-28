// ارتباط چند گوشی. این فایل چیزی از قواعد بازی نمی‌داند.
// Everything on the wire is encrypted with the room key, which lives only in the link (after #).
// Private cards are also sealed to one player's public key, so other players in the room can't read them.
const Net=(()=>{
  const BROKERS=['wss://broker.emqx.io:8084/mqtt','wss://broker.hivemq.com:8884/mqtt']; // both at once, for redundancy
  const enc=new TextEncoder(),dec=new TextDecoder(),sub=()=>crypto.subtle;
  const b64=u=>btoa(Array.from(new Uint8Array(u),c=>String.fromCharCode(c)).join('')).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
  const un=s=>Uint8Array.from(atob(s.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
  const rand=n=>b64(crypto.getRandomValues(new Uint8Array(n)));
  const EC={name:'ECDH',namedCurve:'P-256'};
  const lock=async(k,bytes)=>{const iv=crypto.getRandomValues(new Uint8Array(12)),c=new Uint8Array(await sub().encrypt({name:'AES-GCM',iv},k,bytes)),o=new Uint8Array(12+c.length);o.set(iv);o.set(c,12);return o};
  const open=(k,u)=>sub().decrypt({name:'AES-GCM',iv:u.slice(0,12)},k,u.slice(12));
  const shared=async(priv,pub)=>sub().deriveKey({name:'ECDH',public:await sub().importKey('raw',un(pub),EC,false,[])},await sub().importKey('jwk',priv,EC,false,['deriveKey']),{name:'AES-GCM',length:256},false,['encrypt','decrypt']);
  async function pair(){const k=await sub().generateKey(EC,true,['deriveKey']);
    return {priv:await sub().exportKey('jwk',k.privateKey),pub:b64(await sub().exportKey('raw',k.publicKey))}}
  // cards are padded to one size, so length says nothing about the role
  async function seal(priv,pub,obj){const j=enc.encode(JSON.stringify(obj)),u=new Uint8Array(1024).fill(32);u.set(j);return b64(await lock(await shared(priv,pub),u))}
  async function unseal(priv,pub,box){return JSON.parse(dec.decode(await open(await shared(priv,pub),un(box))))}
  // role 'host' hears players, 'guest' hears the host. on(msg), status(connected)
  async function room(key,role,on,status){
    const h=async t=>new Uint8Array(await sub().digest('SHA-256',enc.encode(t+key)));
    const topic='mfa1/'+[...(await h('topic:')).slice(0,16)].map(x=>x.toString(16).padStart(2,'0')).join('');
    const aes=await sub().importKey('raw',await h('aes:'),'AES-GCM',false,['encrypt','decrypt']);
    const inT=topic+(role==='host'?'/h':'/p'),outT=topic+(role==='host'?'/p':'/h'),retain=role==='host';
    let last=null;
    const cs=BROKERS.map(u=>{const c=mqtt.connect(u,{clientId:'m'+rand(9),keepalive:20,reconnectPeriod:2500,connectTimeout:10000});
      c.on('connect',()=>{c.subscribe(inT,{qos:1});if(last)c.publish(outT,last,{qos:1,retain});status(true)});
      c.on('close',()=>status(cs.some(x=>x.connected)));c.on('error',()=>{});
      c.on('message',async(t,p)=>{if(!p.length)return;let m;try{m=JSON.parse(dec.decode(await open(aes,un(dec.decode(p)))))}catch{return}on(m)});
      return c});
    let q=Promise.resolve();
    return {
      send:m=>q=q.then(async()=>{const p=b64(await lock(aes,enc.encode(JSON.stringify(m))));
        if(retain)last=p;for(const c of cs)if(c.connected)c.publish(outT,p,{qos:1,retain})}),
      close:()=>q=q.then(()=>{for(const c of cs){if(retain&&c.connected)c.publish(outT,'',{qos:1,retain:true});c.end()}})
    };
  }
  return {rand,pair,seal,unseal,room};
})();
