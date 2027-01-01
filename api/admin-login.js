import crypto from 'node:crypto';
import nodemailer from 'nodemailer';
import { response,client,sessionCookie,clearSessionCookie,audit } from './_admin.js';

function otpHash(email,code){const secret=String(process.env.ADMIN_SESSION_SECRET||process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'');if(secret.length<32)throw new Error('ADMIN_SESSION_SECRET must be configured with at least 32 characters.');return crypto.createHmac('sha256',secret).update(email.toLowerCase()+':'+code).digest('hex')}
function timingSafeHex(a,b){const x=Buffer.from(String(a||''),'hex'),y=Buffer.from(String(b||''),'hex');return x.length===y.length&&x.length>0&&crypto.timingSafeEqual(x,y)}
function db(){const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();if(!key)throw new Error('Supabase server connection is not configured.');return client(url,key)}
async function gmail(s){let sender=String(process.env.GMAIL_SENDER||'').trim(),pass=String(process.env.GMAIL_APP_PASSWORD||'').trim();if(!sender||!pass){const q=await s.from('system_settings').select('key,value_json').in('key',['gmail_sender','gmail_app_password']);if(q.error)throw q.error;const map=Object.fromEntries((q.data||[]).map(x=>[x.key,x.value_json]));sender=sender||String(map.gmail_sender?.email||map.gmail_sender||'').trim();pass=pass||String(map.gmail_app_password?.password||map.gmail_app_password||'').trim()}if(!sender||!pass)throw Object.assign(new Error('Gmail OTP delivery is not configured. Add GMAIL_SENDER and GMAIL_APP_PASSWORD to the admin server environment.'),{status:503});return{sender,transporter:nodemailer.createTransport({service:'gmail',auth:{user:sender,pass}})}}
export async function POST(request){
 if(request.method!=='POST')return response(405,{ok:false,error:'POST required'});
 try{
  const body=await request.json().catch(()=>({})),action=String(body.action||'');
  if(action==='logout')return new Response(JSON.stringify({ok:true}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':clearSessionCookie()}});
  if(action==='session'){
   const cookies=String(request.headers.get('cookie')||'');if(!cookies.includes('exc26_admin_session='))throw Object.assign(new Error('Admin login required.'),{status:401});
   const {identifyAdmin}=await import('./_admin.js');const ctx=await identifyAdmin(request,body.username);return response(200,{ok:true,admin:ctx.admin});
  }
  const s=db();
  const email=String(body.email||'').trim().toLowerCase();
  if(!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email))return response(400,{ok:false,error:'Enter a valid Gmail address.'});
  if(action==='request_otp'){
   const account=await s.from('admin_accounts').select('id,email,display_name,enabled').eq('email',email).eq('enabled',true).maybeSingle();
   if(account.error)throw account.error;
   if(!account.data)return response(200,{ok:true,message:'If this Gmail belongs to an enabled administrator, a 6-digit code has been sent.'});
   const previous=await s.from('admin_login_otps').select('sent_at').eq('email',email).maybeSingle();if(previous.error)throw previous.error;
   if(previous.data?.sent_at&&Date.now()-new Date(previous.data.sent_at).getTime()<60_000)return response(429,{ok:false,error:'Please wait 60 seconds before requesting another code.'});
   const code=String(crypto.randomInt(0,1_000_000)).padStart(6,'0'),sentAt=new Date().toISOString();
   const saved=await s.from('admin_login_otps').upsert({email,code_hash:otpHash(email,code),sent_at:sentAt,expires_at:new Date(Date.now()+10*60_000).toISOString(),attempts:0,used_at:null},{onConflict:'email'});if(saved.error)throw saved.error;
   const {sender,transporter}=await gmail(s);
   await transporter.sendMail({from:sender,to:email,subject:'Your EXCELSIOR’27 admin login code',text:'Your EXCELSIOR’27 admin login code is '+code+'. It expires in 10 minutes. If you did not request this code, ignore this email.',html:'<div style="font-family:Arial,sans-serif;max-width:520px;margin:auto;padding:28px;background:#101820;color:#fff;border-radius:16px"><div style="font-size:13px;letter-spacing:3px;color:#9be7b0">EXCELSIOR’27 · ADMIN</div><h2>Login verification</h2><p>Your one-time login code is:</p><div style="font-size:34px;letter-spacing:9px;font-weight:700;padding:18px;background:#1d2b35;border-radius:10px;text-align:center">'+code+'</div><p>This code expires in 10 minutes. Do not share it with anyone.</p></div>'});
   return response(200,{ok:true,message:'If this Gmail belongs to an enabled administrator, a 6-digit code has been sent.'});
  }
  if(action==='verify_otp'){
   const code=String(body.otp||'').trim();if(!/^\d{6}$/.test(code))return response(400,{ok:false,error:'Enter the 6-digit code.'});
   const account=await s.from('admin_accounts').select('id,email,display_name,enabled').eq('email',email).eq('enabled',true).maybeSingle();if(account.error)throw account.error;if(!account.data)return response(401,{ok:false,error:'Invalid or expired code.'});
   const q=await s.from('admin_login_otps').select('code_hash,expires_at,attempts,used_at').eq('email',email).maybeSingle();if(q.error)throw q.error;const row=q.data;
   if(!row||row.used_at||new Date(row.expires_at).getTime()<Date.now()||Number(row.attempts||0)>=5)return response(401,{ok:false,error:'Invalid or expired code. Request a new one.'});
   if(!timingSafeHex(row.code_hash,otpHash(email,code))){await s.from('admin_login_otps').update({attempts:Number(row.attempts||0)+1}).eq('email',email).is('used_at',null);return response(401,{ok:false,error:'Invalid or expired code.'});}
   const used=await s.from('admin_login_otps').update({used_at:new Date().toISOString()}).eq('email',email).eq('code_hash',row.code_hash).is('used_at',null).gt('expires_at',new Date().toISOString()).lt('attempts',5).select('email').maybeSingle();if(used.error)throw used.error;if(!used.data)return response(409,{ok:false,error:'This code has already been used. Request a new one.'});
   const admin={username:email,display_name:account.data.display_name||email,role:email===String(process.env.ADMIN_OWNER_EMAIL||'vijayahariharan1172007@gmail.com').trim().toLowerCase()?'owner':'admin',email:account.data.email,phone:'',id:account.data.id,enabled:true};
   await audit({admin,supabase:s},'admin_enter',{method:'gmail_otp'});return new Response(JSON.stringify({ok:true,admin}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':sessionCookie(email)}});
  }
  return response(400,{ok:false,error:'Unsupported login action.'});
 }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin login failed.'});}
}
