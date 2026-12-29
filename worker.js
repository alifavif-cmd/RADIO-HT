// Binding KV: NAMA. Secret: KODE (kode grup), SA (isi file service account)
const ORIGIN='https://alifavif-cmd.github.io';
const head={'Access-Control-Allow-Origin':ORIGIN,'Access-Control-Allow-Headers':'content-type','Access-Control-Allow-Methods':'POST,OPTIONS'};
const out=(t,s=200)=>new Response(t,{status:s,headers:head});
const b64=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
const enc=o=>b64(new TextEncoder().encode(JSON.stringify(o)));
async function akses(sa){
  const now=Math.floor(Date.now()/1000);
  const data=enc({alg:'RS256',typ:'JWT'})+'.'+enc({iss:sa.client_email,scope:'https://www.googleapis.com/auth/firebase.messaging',aud:sa.token_uri,iat:now,exp:now+3600});
  const der=Uint8Array.from(atob(sa.private_key.replace(/-----[^-]+-----|\s/g,'')),c=>c.charCodeAt(0));
  const key=await crypto.subtle.importKey('pkcs8',der,{name:'RSASSA-PKCS1-v1_5',hash:'SHA-256'},false,['sign']);
  const sig=b64(await crypto.subtle.sign('RSASSA-PKCS1-v1_5',key,new TextEncoder().encode(data)));
  const r=await fetch(sa.token_uri,{method:'POST',body:new URLSearchParams({grant_type:'urn:ietf:params:oauth:grant-type:jwt-bearer',assertion:data+'.'+sig})});
  return (await r.json()).access_token;
}
export default{async fetch(req,env){
  if(req.method!=='POST')return out('OK');
  let d;try{d=await req.json()}catch{return out('Data salah',400)}
  const path=new URL(req.url).pathname;
  if(['/cek','/blokir','/pulih','/ganti'].includes(path)){
    const list=JSON.parse(await env.NAMA.get('blokir')||'{}');
    // kunci lebih dari 12 huruf supaya tidak bentrok dengan nama di /daftar
    const names=JSON.parse(await env.NAMA.get('nama-operator-admin')||'{}');
    const riwayat=JSON.parse(await env.NAMA.get('riwayat-operator')||'{}');
    // catat operator; tulis hanya kalau baru, ganti nama, atau sudah 6 jam (hemat kuota KV)
    if(path==='/cek'&&/^[a-z0-9]{4,20}$/.test(d.uid||'')){
      const n=String(d.me||'').trim().slice(0,12),r=riwayat[d.uid];
      if(n&&(!r||r.n!==n||Date.now()-r.t>216e5)){
        riwayat[d.uid]={n,t:Date.now()};
        const baru=Object.entries(riwayat).sort((a,b)=>b[1].t-a[1].t).slice(0,200);
        await env.NAMA.put('riwayat-operator',JSON.stringify(Object.fromEntries(baru)));
      }
    }
    let isAdmin=false;
    if(d.admin){
      const key='gagal:'+req.headers.get('CF-Connecting-IP');
      const gagal=Number(await env.NAMA.get(key)||0);
      if(gagal>=10)return out('Terlalu banyak salah, coba 1 jam lagi',429);
      isAdmin=!!env.ADMIN&&d.admin===env.ADMIN;
      if(!isAdmin){await env.NAMA.put(key,String(gagal+1),{expirationTtl:3600});return out('Kode admin salah',403)}
    }
    if(path!=='/cek'){
      if(!isAdmin)return out('Khusus admin',403);
      if(path==='/ganti'){
        const id=String(d.id).slice(0,20),n=String(d.name||'').trim().slice(0,12);
        if(n)names[id]=n;else delete names[id];
        await env.NAMA.put('nama-operator-admin',JSON.stringify(names));
      }else{
        if(path==='/blokir')list[String(d.id).slice(0,20)]=String(d.name).slice(0,12);else delete list[d.id];
        await env.NAMA.put('blokir',JSON.stringify(list));
      }
    }
    return out(JSON.stringify(isAdmin?{list,names,riwayat}:{ids:Object.keys(list),names}));
  }
  if(!env.KODE||d.kode!==env.KODE)return out('Kode grup salah',403);
  const nama=x=>String(x||'').trim().toLowerCase().slice(0,12);
  if(new URL(req.url).pathname==='/daftar'){await env.NAMA.put(nama(d.name),String(d.token));return out('Nama terdaftar')}
  const token=await env.NAMA.get(nama(d.to));
  if(!token)return out('Nama belum terdaftar',404);
  const sa=JSON.parse(env.SA);
  const r=await fetch(`https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`,{method:'POST',
    headers:{Authorization:'Bearer '+await akses(sa),'content-type':'application/json'},
    body:JSON.stringify({message:{token,data:{from:String(d.from),freq:String(d.freq)},android:{priority:'HIGH',ttl:'30s'}}})});
  return out(r.ok?'Memanggil…':'Gagal mengirim',r.ok?200:502);
}};
