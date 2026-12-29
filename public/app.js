const $=id=>document.getElementById(id),v=id=>$(id).value;
async function api(path,body){const r=await fetch('/api/'+path,body&&{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify(body)});
  const d=await r.json().catch(()=>({error:'Too many requests, wait a while'}));if(d.message||d.error)$('msg').textContent=d.message||d.error;return r.ok?d:null}
async function refresh(){const r=await fetch('/api/me'),ok=r.ok;$('dash').hidden=!ok;$('authBox').hidden=ok;if(!ok)return;
  const d=await r.json();$('balance').textContent=`${d.email} | Balance ₹${d.balance}`;
  $('history').replaceChildren(...d.history.map(t=>Object.assign(document.createElement('li'),{textContent:`${t.from} → ${t.to}: ₹${t.amount} ${t.note}`})))}
const on=(id,path,body)=>$(id).onclick=async()=>{if(await api(path,body()))refresh()};
const creds=()=>({email:v('email'),password:v('password')});
on('register','register',creds);on('login','login',creds);
on('verify','verify',()=>({email:v('email'),otp:v('otp')}));
on('transfer','transfer',()=>({to:v('to'),amount:v('amount'),note:v('note')}));
on('confirm','confirm',()=>({otp:v('txotp')}));
on('logout','logout',()=>({}));
refresh();
