import crypto from 'node:crypto';
import { response,authenticateAdmin,identifyAdmin,audit,sessionCookie,clearSessionCookie,client } from './_admin.js';
function hashPassword(password){const salt=crypto.randomBytes(16);const derived=crypto.scryptSync(String(password),salt,64);return 'scrypt$'+salt.toString('hex')+'$'+derived.toString('hex')}
function verifyPasswordHash(password,passwordHash){const stored=String(passwordHash||'');if(stored.startsWith('scrypt$')){const parts=stored.split('$');if(parts.length!==3)return false;try{const salt=Buffer.from(parts[1],'hex'),expected=Buffer.from(parts[2],'hex');if(salt.length!==16||expected.length!==64)return false;return crypto.timingSafeEqual(crypto.scryptSync(String(password),salt,64),expected)}catch{return false}}const actual=Buffer.from(crypto.createHash('sha256').update(String(password)).digest('hex'));const expected=Buffer.from(stored);return actual.length===expected.length&&crypto.timingSafeEqual(actual,expected)}
function normalizeUsername(username){const value=String(username||'').trim().toLowerCase();return value==='vijayahariharan1172007@gmail.com'?'exc26admin01':value}
function operatorMeta(username){username=normalizeUsername(username);const i=Number(String(username||'').replace('exc26admin',''));if(!i||i<1||i>10)return null;return{username:'exc26admin'+String(i).padStart(2,'0'),display_name:'EXCELSIOR Admin '+String(i).padStart(2,'0'),role:i===1?'owner':'admin',email:i===1?'vijayahariharan1172007@gmail.com':'exc26admin'+String(i).padStart(2,'0')+'@excelsior26.local',phone:'',id:null,enabled:true};}
const ADMIN_DIRECTORY=[
 {email:'vijayahariharan1172007@gmail.com',display_name:'Vijayahariharan',enabled:true,created_by:'system:bootstrap'},
 {email:'exc26admin02@excelsior26.local',display_name:'Thangalakshmi',enabled:true,created_by:'system:bootstrap'},
 {email:'exc26admin03@excelsior26.local',display_name:'Prabhanjani',enabled:true,created_by:'system:bootstrap'},
 {email:'exc26admin04@excelsior26.local',display_name:'Arundhathi',enabled:true,created_by:'system:bootstrap'},
 {email:'exc26admin05@excelsior26.local',display_name:'Sujay',enabled:true,created_by:'system:bootstrap'},
 {email:'exc26admin06@excelsior26.local',display_name:'Sriraam',enabled:true,created_by:'system:bootstrap'},
 {email:'exc26admin07@excelsior26.local',display_name:'Thejeswini',enabled:true,created_by:'system:bootstrap'},
 {email:'exc26admin08@excelsior26.local',display_name:'Dr. Rajukumaran — Faculty',enabled:true,created_by:'system:bootstrap'},
 {email:'exc26admin09@excelsior26.local',display_name:'Admin 09',enabled:true,created_by:'system:bootstrap'},
 {email:'exc26admin10@excelsior26.local',display_name:'Admin 10',enabled:true,created_by:'system:bootstrap'}
];

export async function POST(request){
  if(request.method!=='POST') return response(405,{ok:false,error:'POST required'});
  try{
    const body=await request.json().catch(()=>({}));
    if(body.action==='session'){const ctx=await identifyAdmin(request,body.username);return response(200,{ok:true,admin:ctx.admin});}
    if(body.action==='change_password'){
      const ctx=await identifyAdmin(request,body.username);
      const current=String(body.currentPassword||'');
      const next=String(body.newPassword||'');
      if(next.length<8)return response(400,{ok:false,error:'New password must be at least 8 characters.'});
      if(next.length>128)return response(400,{ok:false,error:'New password is too long.'});
      if(!current)return response(400,{ok:false,error:'Current password is required.'});
      const q=await ctx.supabase.from('admin_credentials').select('password_hash').eq('username',ctx.admin.username).maybeSingle();
      if(q.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
      if(!q.data?.password_hash||!verifyPasswordHash(current,q.data.password_hash))throw Object.assign(new Error('Current password is incorrect.'),{status:401});
      if(verifyPasswordHash(next,q.data.password_hash))return response(400,{ok:false,error:'New password must be different from the current password.'});
      const u=await ctx.supabase.from('admin_credentials').update({password_hash:hashPassword(next),updated_at:new Date().toISOString()}).eq('username',ctx.admin.username);
      if(u.error)throw Object.assign(new Error('Password could not be changed.'),{status:500});
      await audit(ctx,'admin_password_changed',{});
      return response(200,{ok:true,message:'Password changed successfully.'});
    }
    if(body.action==='logout') return new Response(JSON.stringify({ok:true}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':clearSessionCookie()}});
    const username=normalizeUsername(body.username);
    const password=String(body.password||'');
    if(!username||!password)return response(400,{ok:false,error:'Username and password are required.'});
    const meta=operatorMeta(username);
    if(!meta)return response(401,{ok:false,error:'Invalid username or password.'});
    const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
    const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
    if(!key)throw Object.assign(new Error('Server-only Supabase service role key is not configured.'),{status:503});const store=client(url,key,username);
    const stored=await store.from('admin_credentials').select('password_hash').eq('username',username).maybeSingle();
    if(stored.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
    let user=meta;
    if(stored.data?.password_hash){
      if(!verifyPasswordHash(password,stored.data.password_hash))throw Object.assign(new Error('Invalid username or password.'),{status:401});
      if(!String(stored.data.password_hash).startsWith('scrypt$')){
        const upgraded=await store.from('admin_credentials').update({password_hash:hashPassword(password),updated_at:new Date().toISOString()}).eq('username',username);
        if(upgraded.error)throw Object.assign(new Error('Password hash upgrade failed. Please try again.'),{status:503});
      }
    }else{
      user=authenticateAdmin(username,password);
      const boot=await store.from('admin_credentials').insert({username,password_hash:hashPassword(password)});
      if(boot.error)throw Object.assign(new Error('Password store could not be initialized.'),{status:503});
    }
    const admin=user;
    const seeded=await store.from('admin_accounts').upsert(ADMIN_DIRECTORY,{onConflict:'email',ignoreDuplicates:true});
    if(seeded.error)throw Object.assign(new Error('Administrator directory could not be initialized.'),{status:503});
    const account=await store.from('admin_accounts').select('id,enabled').eq('email',admin.email).maybeSingle();
    if(account.error)throw Object.assign(new Error('Administrator status could not be verified.'),{status:503});
    if(account.data?.enabled===false)throw Object.assign(new Error('This administrator account has been disabled. Contact the owner.'),{status:403});
    try{
      const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
      const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
      await audit({admin,supabase:client(url,key,user.username)},'admin_enter',{method:'password'});
    }catch(_e){}
    return new Response(JSON.stringify({ok:true,admin}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':sessionCookie(user.username)}});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin login failed'});}
}
+salt.toString('hex')+'
function normalizeUsername(username){const value=String(username||'').trim().toLowerCase();return value==='vijayahariharan1172007@gmail.com'?'exc26admin01':value}
function operatorMeta(username){username=normalizeUsername(username);const i=Number(String(username||'').replace('exc26admin',''));if(!i||i<1||i>10)return null;return{username:'exc26admin'+String(i).padStart(2,'0'),display_name:'EXCELSIOR Admin '+String(i).padStart(2,'0'),role:i===1?'owner':'admin',email:i===1?'vijayahariharan1172007@gmail.com':'exc26admin'+String(i).padStart(2,'0')+'@excelsior26.local',phone:'',id:null,enabled:true};}

export async function POST(request){
  if(request.method!=='POST') return response(405,{ok:false,error:'POST required'});
  try{
    const body=await request.json().catch(()=>({}));
    if(body.action==='session'){const ctx=await identifyAdmin(request,body.username);return response(200,{ok:true,admin:ctx.admin});}
    if(body.action==='change_password'){
      const ctx=await identifyAdmin(request,body.username);
      const current=String(body.currentPassword||'');
      const next=String(body.newPassword||'');
      if(next.length<8)return response(400,{ok:false,error:'New password must be at least 8 characters.'});
      if(next.length>128)return response(400,{ok:false,error:'New password is too long.'});
      if(!current)return response(400,{ok:false,error:'Current password is required.'});
      const q=await ctx.supabase.from('admin_credentials').select('password_hash').eq('username',ctx.admin.username).maybeSingle();
      if(q.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
      if(!q.data?.password_hash||!verifyPasswordHash(current,q.data.password_hash))throw Object.assign(new Error('Current password is incorrect.'),{status:401});
      if(verifyPasswordHash(next,q.data.password_hash))return response(400,{ok:false,error:'New password must be different from the current password.'});
      const u=await ctx.supabase.from('admin_credentials').update({password_hash:hashPassword(next),updated_at:new Date().toISOString()}).eq('username',ctx.admin.username);
      if(u.error)throw Object.assign(new Error('Password could not be changed.'),{status:500});
      await audit(ctx,'admin_password_changed',{});
      return response(200,{ok:true,message:'Password changed successfully.'});
    }
    if(body.action==='logout') return new Response(JSON.stringify({ok:true}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':clearSessionCookie()}});
    const username=normalizeUsername(body.username);
    const password=String(body.password||'');
    if(!username||!password)return response(400,{ok:false,error:'Username and password are required.'});
    const meta=operatorMeta(username);
    if(!meta)return response(401,{ok:false,error:'Invalid username or password.'});
    const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
    const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
    if(!key)throw Object.assign(new Error('Server-only Supabase service role key is not configured.'),{status:503});const store=client(url,key,username);
    const stored=await store.from('admin_credentials').select('password_hash').eq('username',username).maybeSingle();
    if(stored.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
    let user=meta;
    if(stored.data?.password_hash){
      if(!verifyPasswordHash(password,stored.data.password_hash))throw Object.assign(new Error('Invalid username or password.'),{status:401});
    }else{
      user=authenticateAdmin(username,password);
      const boot=await store.from('admin_credentials').insert({username,password_hash:hashPassword(password)});
      if(boot.error)throw Object.assign(new Error('Password store could not be initialized.'),{status:503});
    }
    const admin=user;
    try{
      const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
      const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
      await audit({admin,supabase:client(url,key,user.username)},'admin_enter',{method:'password'});
    }catch(_e){}
    return new Response(JSON.stringify({ok:true,admin}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':sessionCookie(user.username)}});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin login failed'});}
}
+derived.toString('hex')}
function verifyPasswordHash(password,passwordHash){const stored=String(passwordHash||'');if(stored.startsWith('scrypt
function normalizeUsername(username){const value=String(username||'').trim().toLowerCase();return value==='vijayahariharan1172007@gmail.com'?'exc26admin01':value}
function operatorMeta(username){username=normalizeUsername(username);const i=Number(String(username||'').replace('exc26admin',''));if(!i||i<1||i>10)return null;return{username:'exc26admin'+String(i).padStart(2,'0'),display_name:'EXCELSIOR Admin '+String(i).padStart(2,'0'),role:i===1?'owner':'admin',email:i===1?'vijayahariharan1172007@gmail.com':'exc26admin'+String(i).padStart(2,'0')+'@excelsior26.local',phone:'',id:null,enabled:true};}

export async function POST(request){
  if(request.method!=='POST') return response(405,{ok:false,error:'POST required'});
  try{
    const body=await request.json().catch(()=>({}));
    if(body.action==='session'){const ctx=await identifyAdmin(request,body.username);return response(200,{ok:true,admin:ctx.admin});}
    if(body.action==='change_password'){
      const ctx=await identifyAdmin(request,body.username);
      const current=String(body.currentPassword||'');
      const next=String(body.newPassword||'');
      if(next.length<8)return response(400,{ok:false,error:'New password must be at least 8 characters.'});
      if(next.length>128)return response(400,{ok:false,error:'New password is too long.'});
      if(!current)return response(400,{ok:false,error:'Current password is required.'});
      const q=await ctx.supabase.from('admin_credentials').select('password_hash').eq('username',ctx.admin.username).maybeSingle();
      if(q.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
      if(!q.data?.password_hash||!verifyPasswordHash(current,q.data.password_hash))throw Object.assign(new Error('Current password is incorrect.'),{status:401});
      if(verifyPasswordHash(next,q.data.password_hash))return response(400,{ok:false,error:'New password must be different from the current password.'});
      const u=await ctx.supabase.from('admin_credentials').update({password_hash:hashPassword(next),updated_at:new Date().toISOString()}).eq('username',ctx.admin.username);
      if(u.error)throw Object.assign(new Error('Password could not be changed.'),{status:500});
      await audit(ctx,'admin_password_changed',{});
      return response(200,{ok:true,message:'Password changed successfully.'});
    }
    if(body.action==='logout') return new Response(JSON.stringify({ok:true}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':clearSessionCookie()}});
    const username=normalizeUsername(body.username);
    const password=String(body.password||'');
    if(!username||!password)return response(400,{ok:false,error:'Username and password are required.'});
    const meta=operatorMeta(username);
    if(!meta)return response(401,{ok:false,error:'Invalid username or password.'});
    const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
    const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
    if(!key)throw Object.assign(new Error('Server-only Supabase service role key is not configured.'),{status:503});const store=client(url,key,username);
    const stored=await store.from('admin_credentials').select('password_hash').eq('username',username).maybeSingle();
    if(stored.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
    let user=meta;
    if(stored.data?.password_hash){
      if(!verifyPasswordHash(password,stored.data.password_hash))throw Object.assign(new Error('Invalid username or password.'),{status:401});
    }else{
      user=authenticateAdmin(username,password);
      const boot=await store.from('admin_credentials').insert({username,password_hash:hashPassword(password)});
      if(boot.error)throw Object.assign(new Error('Password store could not be initialized.'),{status:503});
    }
    const admin=user;
    try{
      const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
      const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
      await audit({admin,supabase:client(url,key,user.username)},'admin_enter',{method:'password'});
    }catch(_e){}
    return new Response(JSON.stringify({ok:true,admin}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':sessionCookie(user.username)}});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin login failed'});}
}
)){const parts=stored.split('
function normalizeUsername(username){const value=String(username||'').trim().toLowerCase();return value==='vijayahariharan1172007@gmail.com'?'exc26admin01':value}
function operatorMeta(username){username=normalizeUsername(username);const i=Number(String(username||'').replace('exc26admin',''));if(!i||i<1||i>10)return null;return{username:'exc26admin'+String(i).padStart(2,'0'),display_name:'EXCELSIOR Admin '+String(i).padStart(2,'0'),role:i===1?'owner':'admin',email:i===1?'vijayahariharan1172007@gmail.com':'exc26admin'+String(i).padStart(2,'0')+'@excelsior26.local',phone:'',id:null,enabled:true};}

export async function POST(request){
  if(request.method!=='POST') return response(405,{ok:false,error:'POST required'});
  try{
    const body=await request.json().catch(()=>({}));
    if(body.action==='session'){const ctx=await identifyAdmin(request,body.username);return response(200,{ok:true,admin:ctx.admin});}
    if(body.action==='change_password'){
      const ctx=await identifyAdmin(request,body.username);
      const current=String(body.currentPassword||'');
      const next=String(body.newPassword||'');
      if(next.length<8)return response(400,{ok:false,error:'New password must be at least 8 characters.'});
      if(next.length>128)return response(400,{ok:false,error:'New password is too long.'});
      if(!current)return response(400,{ok:false,error:'Current password is required.'});
      const q=await ctx.supabase.from('admin_credentials').select('password_hash').eq('username',ctx.admin.username).maybeSingle();
      if(q.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
      if(!q.data?.password_hash||!verifyPasswordHash(current,q.data.password_hash))throw Object.assign(new Error('Current password is incorrect.'),{status:401});
      if(verifyPasswordHash(next,q.data.password_hash))return response(400,{ok:false,error:'New password must be different from the current password.'});
      const u=await ctx.supabase.from('admin_credentials').update({password_hash:hashPassword(next),updated_at:new Date().toISOString()}).eq('username',ctx.admin.username);
      if(u.error)throw Object.assign(new Error('Password could not be changed.'),{status:500});
      await audit(ctx,'admin_password_changed',{});
      return response(200,{ok:true,message:'Password changed successfully.'});
    }
    if(body.action==='logout') return new Response(JSON.stringify({ok:true}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':clearSessionCookie()}});
    const username=normalizeUsername(body.username);
    const password=String(body.password||'');
    if(!username||!password)return response(400,{ok:false,error:'Username and password are required.'});
    const meta=operatorMeta(username);
    if(!meta)return response(401,{ok:false,error:'Invalid username or password.'});
    const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
    const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
    if(!key)throw Object.assign(new Error('Server-only Supabase service role key is not configured.'),{status:503});const store=client(url,key,username);
    const stored=await store.from('admin_credentials').select('password_hash').eq('username',username).maybeSingle();
    if(stored.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
    let user=meta;
    if(stored.data?.password_hash){
      if(!verifyPasswordHash(password,stored.data.password_hash))throw Object.assign(new Error('Invalid username or password.'),{status:401});
    }else{
      user=authenticateAdmin(username,password);
      const boot=await store.from('admin_credentials').insert({username,password_hash:hashPassword(password)});
      if(boot.error)throw Object.assign(new Error('Password store could not be initialized.'),{status:503});
    }
    const admin=user;
    try{
      const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
      const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
      await audit({admin,supabase:client(url,key,user.username)},'admin_enter',{method:'password'});
    }catch(_e){}
    return new Response(JSON.stringify({ok:true,admin}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':sessionCookie(user.username)}});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin login failed'});}
}
);if(parts.length!==3)return false;try{const salt=Buffer.from(parts[1],'hex'),expected=Buffer.from(parts[2],'hex');if(salt.length!==16||expected.length!==64)return false;return crypto.timingSafeEqual(crypto.scryptSync(String(password),salt,64),expected)}catch{return false}}const actual=Buffer.from(crypto.createHash('sha256').update(String(password)).digest('hex'));const expected=Buffer.from(stored);return actual.length===expected.length&&crypto.timingSafeEqual(actual,expected)}
function normalizeUsername(username){const value=String(username||'').trim().toLowerCase();return value==='vijayahariharan1172007@gmail.com'?'exc26admin01':value}
function operatorMeta(username){username=normalizeUsername(username);const i=Number(String(username||'').replace('exc26admin',''));if(!i||i<1||i>10)return null;return{username:'exc26admin'+String(i).padStart(2,'0'),display_name:'EXCELSIOR Admin '+String(i).padStart(2,'0'),role:i===1?'owner':'admin',email:i===1?'vijayahariharan1172007@gmail.com':'exc26admin'+String(i).padStart(2,'0')+'@excelsior26.local',phone:'',id:null,enabled:true};}

export async function POST(request){
  if(request.method!=='POST') return response(405,{ok:false,error:'POST required'});
  try{
    const body=await request.json().catch(()=>({}));
    if(body.action==='session'){const ctx=await identifyAdmin(request,body.username);return response(200,{ok:true,admin:ctx.admin});}
    if(body.action==='change_password'){
      const ctx=await identifyAdmin(request,body.username);
      const current=String(body.currentPassword||'');
      const next=String(body.newPassword||'');
      if(next.length<8)return response(400,{ok:false,error:'New password must be at least 8 characters.'});
      if(next.length>128)return response(400,{ok:false,error:'New password is too long.'});
      if(!current)return response(400,{ok:false,error:'Current password is required.'});
      const q=await ctx.supabase.from('admin_credentials').select('password_hash').eq('username',ctx.admin.username).maybeSingle();
      if(q.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
      if(!q.data?.password_hash||!verifyPasswordHash(current,q.data.password_hash))throw Object.assign(new Error('Current password is incorrect.'),{status:401});
      if(verifyPasswordHash(next,q.data.password_hash))return response(400,{ok:false,error:'New password must be different from the current password.'});
      const u=await ctx.supabase.from('admin_credentials').update({password_hash:hashPassword(next),updated_at:new Date().toISOString()}).eq('username',ctx.admin.username);
      if(u.error)throw Object.assign(new Error('Password could not be changed.'),{status:500});
      await audit(ctx,'admin_password_changed',{});
      return response(200,{ok:true,message:'Password changed successfully.'});
    }
    if(body.action==='logout') return new Response(JSON.stringify({ok:true}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':clearSessionCookie()}});
    const username=normalizeUsername(body.username);
    const password=String(body.password||'');
    if(!username||!password)return response(400,{ok:false,error:'Username and password are required.'});
    const meta=operatorMeta(username);
    if(!meta)return response(401,{ok:false,error:'Invalid username or password.'});
    const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
    const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
    if(!key)throw Object.assign(new Error('Server-only Supabase service role key is not configured.'),{status:503});const store=client(url,key,username);
    const stored=await store.from('admin_credentials').select('password_hash').eq('username',username).maybeSingle();
    if(stored.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
    let user=meta;
    if(stored.data?.password_hash){
      if(!verifyPasswordHash(password,stored.data.password_hash))throw Object.assign(new Error('Invalid username or password.'),{status:401});
    }else{
      user=authenticateAdmin(username,password);
      const boot=await store.from('admin_credentials').insert({username,password_hash:hashPassword(password)});
      if(boot.error)throw Object.assign(new Error('Password store could not be initialized.'),{status:503});
    }
    const admin=user;
    try{
      const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
      const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
      await audit({admin,supabase:client(url,key,user.username)},'admin_enter',{method:'password'});
    }catch(_e){}
    return new Response(JSON.stringify({ok:true,admin}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':sessionCookie(user.username)}});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin login failed'});}
}
)){const upgraded=await store.from('admin_credentials').update({password_hash:hashPassword(password),updated_at:new Date().toISOString()}).eq('username',username);if(upgraded.error)throw Object.assign(new Error('Password hash upgrade failed. Please try again.'),{status:503});}
    }else{
      user=authenticateAdmin(username,password);
      const boot=await store.from('admin_credentials').insert({username,password_hash:hashPassword(password)});
      if(boot.error)throw Object.assign(new Error('Password store could not be initialized.'),{status:503});
    }
    const admin=user;
    try{
      const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
      const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
      await audit({admin,supabase:client(url,key,user.username)},'admin_enter',{method:'password'});
    }catch(_e){}
    return new Response(JSON.stringify({ok:true,admin}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':sessionCookie(user.username)}});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin login failed'});}
}
+salt.toString('hex')+'
function normalizeUsername(username){const value=String(username||'').trim().toLowerCase();return value==='vijayahariharan1172007@gmail.com'?'exc26admin01':value}
function operatorMeta(username){username=normalizeUsername(username);const i=Number(String(username||'').replace('exc26admin',''));if(!i||i<1||i>10)return null;return{username:'exc26admin'+String(i).padStart(2,'0'),display_name:'EXCELSIOR Admin '+String(i).padStart(2,'0'),role:i===1?'owner':'admin',email:i===1?'vijayahariharan1172007@gmail.com':'exc26admin'+String(i).padStart(2,'0')+'@excelsior26.local',phone:'',id:null,enabled:true};}

export async function POST(request){
  if(request.method!=='POST') return response(405,{ok:false,error:'POST required'});
  try{
    const body=await request.json().catch(()=>({}));
    if(body.action==='session'){const ctx=await identifyAdmin(request,body.username);return response(200,{ok:true,admin:ctx.admin});}
    if(body.action==='change_password'){
      const ctx=await identifyAdmin(request,body.username);
      const current=String(body.currentPassword||'');
      const next=String(body.newPassword||'');
      if(next.length<8)return response(400,{ok:false,error:'New password must be at least 8 characters.'});
      if(next.length>128)return response(400,{ok:false,error:'New password is too long.'});
      if(!current)return response(400,{ok:false,error:'Current password is required.'});
      const q=await ctx.supabase.from('admin_credentials').select('password_hash').eq('username',ctx.admin.username).maybeSingle();
      if(q.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
      if(!q.data?.password_hash||!verifyPasswordHash(current,q.data.password_hash))throw Object.assign(new Error('Current password is incorrect.'),{status:401});
      if(verifyPasswordHash(next,q.data.password_hash))return response(400,{ok:false,error:'New password must be different from the current password.'});
      const u=await ctx.supabase.from('admin_credentials').update({password_hash:hashPassword(next),updated_at:new Date().toISOString()}).eq('username',ctx.admin.username);
      if(u.error)throw Object.assign(new Error('Password could not be changed.'),{status:500});
      await audit(ctx,'admin_password_changed',{});
      return response(200,{ok:true,message:'Password changed successfully.'});
    }
    if(body.action==='logout') return new Response(JSON.stringify({ok:true}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':clearSessionCookie()}});
    const username=normalizeUsername(body.username);
    const password=String(body.password||'');
    if(!username||!password)return response(400,{ok:false,error:'Username and password are required.'});
    const meta=operatorMeta(username);
    if(!meta)return response(401,{ok:false,error:'Invalid username or password.'});
    const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
    const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
    if(!key)throw Object.assign(new Error('Server-only Supabase service role key is not configured.'),{status:503});const store=client(url,key,username);
    const stored=await store.from('admin_credentials').select('password_hash').eq('username',username).maybeSingle();
    if(stored.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
    let user=meta;
    if(stored.data?.password_hash){
      if(!verifyPasswordHash(password,stored.data.password_hash))throw Object.assign(new Error('Invalid username or password.'),{status:401});
    }else{
      user=authenticateAdmin(username,password);
      const boot=await store.from('admin_credentials').insert({username,password_hash:hashPassword(password)});
      if(boot.error)throw Object.assign(new Error('Password store could not be initialized.'),{status:503});
    }
    const admin=user;
    try{
      const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
      const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
      await audit({admin,supabase:client(url,key,user.username)},'admin_enter',{method:'password'});
    }catch(_e){}
    return new Response(JSON.stringify({ok:true,admin}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':sessionCookie(user.username)}});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin login failed'});}
}
+derived.toString('hex')}
function verifyPasswordHash(password,passwordHash){const stored=String(passwordHash||'');if(stored.startsWith('scrypt
function normalizeUsername(username){const value=String(username||'').trim().toLowerCase();return value==='vijayahariharan1172007@gmail.com'?'exc26admin01':value}
function operatorMeta(username){username=normalizeUsername(username);const i=Number(String(username||'').replace('exc26admin',''));if(!i||i<1||i>10)return null;return{username:'exc26admin'+String(i).padStart(2,'0'),display_name:'EXCELSIOR Admin '+String(i).padStart(2,'0'),role:i===1?'owner':'admin',email:i===1?'vijayahariharan1172007@gmail.com':'exc26admin'+String(i).padStart(2,'0')+'@excelsior26.local',phone:'',id:null,enabled:true};}

export async function POST(request){
  if(request.method!=='POST') return response(405,{ok:false,error:'POST required'});
  try{
    const body=await request.json().catch(()=>({}));
    if(body.action==='session'){const ctx=await identifyAdmin(request,body.username);return response(200,{ok:true,admin:ctx.admin});}
    if(body.action==='change_password'){
      const ctx=await identifyAdmin(request,body.username);
      const current=String(body.currentPassword||'');
      const next=String(body.newPassword||'');
      if(next.length<8)return response(400,{ok:false,error:'New password must be at least 8 characters.'});
      if(next.length>128)return response(400,{ok:false,error:'New password is too long.'});
      if(!current)return response(400,{ok:false,error:'Current password is required.'});
      const q=await ctx.supabase.from('admin_credentials').select('password_hash').eq('username',ctx.admin.username).maybeSingle();
      if(q.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
      if(!q.data?.password_hash||!verifyPasswordHash(current,q.data.password_hash))throw Object.assign(new Error('Current password is incorrect.'),{status:401});
      if(verifyPasswordHash(next,q.data.password_hash))return response(400,{ok:false,error:'New password must be different from the current password.'});
      const u=await ctx.supabase.from('admin_credentials').update({password_hash:hashPassword(next),updated_at:new Date().toISOString()}).eq('username',ctx.admin.username);
      if(u.error)throw Object.assign(new Error('Password could not be changed.'),{status:500});
      await audit(ctx,'admin_password_changed',{});
      return response(200,{ok:true,message:'Password changed successfully.'});
    }
    if(body.action==='logout') return new Response(JSON.stringify({ok:true}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':clearSessionCookie()}});
    const username=normalizeUsername(body.username);
    const password=String(body.password||'');
    if(!username||!password)return response(400,{ok:false,error:'Username and password are required.'});
    const meta=operatorMeta(username);
    if(!meta)return response(401,{ok:false,error:'Invalid username or password.'});
    const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
    const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
    if(!key)throw Object.assign(new Error('Server-only Supabase service role key is not configured.'),{status:503});const store=client(url,key,username);
    const stored=await store.from('admin_credentials').select('password_hash').eq('username',username).maybeSingle();
    if(stored.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
    let user=meta;
    if(stored.data?.password_hash){
      if(!verifyPasswordHash(password,stored.data.password_hash))throw Object.assign(new Error('Invalid username or password.'),{status:401});
    }else{
      user=authenticateAdmin(username,password);
      const boot=await store.from('admin_credentials').insert({username,password_hash:hashPassword(password)});
      if(boot.error)throw Object.assign(new Error('Password store could not be initialized.'),{status:503});
    }
    const admin=user;
    try{
      const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
      const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
      await audit({admin,supabase:client(url,key,user.username)},'admin_enter',{method:'password'});
    }catch(_e){}
    return new Response(JSON.stringify({ok:true,admin}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':sessionCookie(user.username)}});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin login failed'});}
}
)){const parts=stored.split('
function normalizeUsername(username){const value=String(username||'').trim().toLowerCase();return value==='vijayahariharan1172007@gmail.com'?'exc26admin01':value}
function operatorMeta(username){username=normalizeUsername(username);const i=Number(String(username||'').replace('exc26admin',''));if(!i||i<1||i>10)return null;return{username:'exc26admin'+String(i).padStart(2,'0'),display_name:'EXCELSIOR Admin '+String(i).padStart(2,'0'),role:i===1?'owner':'admin',email:i===1?'vijayahariharan1172007@gmail.com':'exc26admin'+String(i).padStart(2,'0')+'@excelsior26.local',phone:'',id:null,enabled:true};}

export async function POST(request){
  if(request.method!=='POST') return response(405,{ok:false,error:'POST required'});
  try{
    const body=await request.json().catch(()=>({}));
    if(body.action==='session'){const ctx=await identifyAdmin(request,body.username);return response(200,{ok:true,admin:ctx.admin});}
    if(body.action==='change_password'){
      const ctx=await identifyAdmin(request,body.username);
      const current=String(body.currentPassword||'');
      const next=String(body.newPassword||'');
      if(next.length<8)return response(400,{ok:false,error:'New password must be at least 8 characters.'});
      if(next.length>128)return response(400,{ok:false,error:'New password is too long.'});
      if(!current)return response(400,{ok:false,error:'Current password is required.'});
      const q=await ctx.supabase.from('admin_credentials').select('password_hash').eq('username',ctx.admin.username).maybeSingle();
      if(q.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
      if(!q.data?.password_hash||!verifyPasswordHash(current,q.data.password_hash))throw Object.assign(new Error('Current password is incorrect.'),{status:401});
      if(verifyPasswordHash(next,q.data.password_hash))return response(400,{ok:false,error:'New password must be different from the current password.'});
      const u=await ctx.supabase.from('admin_credentials').update({password_hash:hashPassword(next),updated_at:new Date().toISOString()}).eq('username',ctx.admin.username);
      if(u.error)throw Object.assign(new Error('Password could not be changed.'),{status:500});
      await audit(ctx,'admin_password_changed',{});
      return response(200,{ok:true,message:'Password changed successfully.'});
    }
    if(body.action==='logout') return new Response(JSON.stringify({ok:true}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':clearSessionCookie()}});
    const username=normalizeUsername(body.username);
    const password=String(body.password||'');
    if(!username||!password)return response(400,{ok:false,error:'Username and password are required.'});
    const meta=operatorMeta(username);
    if(!meta)return response(401,{ok:false,error:'Invalid username or password.'});
    const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
    const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
    if(!key)throw Object.assign(new Error('Server-only Supabase service role key is not configured.'),{status:503});const store=client(url,key,username);
    const stored=await store.from('admin_credentials').select('password_hash').eq('username',username).maybeSingle();
    if(stored.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
    let user=meta;
    if(stored.data?.password_hash){
      if(!verifyPasswordHash(password,stored.data.password_hash))throw Object.assign(new Error('Invalid username or password.'),{status:401});
    }else{
      user=authenticateAdmin(username,password);
      const boot=await store.from('admin_credentials').insert({username,password_hash:hashPassword(password)});
      if(boot.error)throw Object.assign(new Error('Password store could not be initialized.'),{status:503});
    }
    const admin=user;
    try{
      const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
      const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
      await audit({admin,supabase:client(url,key,user.username)},'admin_enter',{method:'password'});
    }catch(_e){}
    return new Response(JSON.stringify({ok:true,admin}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':sessionCookie(user.username)}});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin login failed'});}
}
);if(parts.length!==3)return false;try{const salt=Buffer.from(parts[1],'hex'),expected=Buffer.from(parts[2],'hex');if(salt.length!==16||expected.length!==64)return false;return crypto.timingSafeEqual(crypto.scryptSync(String(password),salt,64),expected)}catch{return false}}const actual=Buffer.from(crypto.createHash('sha256').update(String(password)).digest('hex'));const expected=Buffer.from(stored);return actual.length===expected.length&&crypto.timingSafeEqual(actual,expected)}
function normalizeUsername(username){const value=String(username||'').trim().toLowerCase();return value==='vijayahariharan1172007@gmail.com'?'exc26admin01':value}
function operatorMeta(username){username=normalizeUsername(username);const i=Number(String(username||'').replace('exc26admin',''));if(!i||i<1||i>10)return null;return{username:'exc26admin'+String(i).padStart(2,'0'),display_name:'EXCELSIOR Admin '+String(i).padStart(2,'0'),role:i===1?'owner':'admin',email:i===1?'vijayahariharan1172007@gmail.com':'exc26admin'+String(i).padStart(2,'0')+'@excelsior26.local',phone:'',id:null,enabled:true};}

export async function POST(request){
  if(request.method!=='POST') return response(405,{ok:false,error:'POST required'});
  try{
    const body=await request.json().catch(()=>({}));
    if(body.action==='session'){const ctx=await identifyAdmin(request,body.username);return response(200,{ok:true,admin:ctx.admin});}
    if(body.action==='change_password'){
      const ctx=await identifyAdmin(request,body.username);
      const current=String(body.currentPassword||'');
      const next=String(body.newPassword||'');
      if(next.length<8)return response(400,{ok:false,error:'New password must be at least 8 characters.'});
      if(next.length>128)return response(400,{ok:false,error:'New password is too long.'});
      if(!current)return response(400,{ok:false,error:'Current password is required.'});
      const q=await ctx.supabase.from('admin_credentials').select('password_hash').eq('username',ctx.admin.username).maybeSingle();
      if(q.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
      if(!q.data?.password_hash||!verifyPasswordHash(current,q.data.password_hash))throw Object.assign(new Error('Current password is incorrect.'),{status:401});
      if(verifyPasswordHash(next,q.data.password_hash))return response(400,{ok:false,error:'New password must be different from the current password.'});
      const u=await ctx.supabase.from('admin_credentials').update({password_hash:hashPassword(next),updated_at:new Date().toISOString()}).eq('username',ctx.admin.username);
      if(u.error)throw Object.assign(new Error('Password could not be changed.'),{status:500});
      await audit(ctx,'admin_password_changed',{});
      return response(200,{ok:true,message:'Password changed successfully.'});
    }
    if(body.action==='logout') return new Response(JSON.stringify({ok:true}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':clearSessionCookie()}});
    const username=normalizeUsername(body.username);
    const password=String(body.password||'');
    if(!username||!password)return response(400,{ok:false,error:'Username and password are required.'});
    const meta=operatorMeta(username);
    if(!meta)return response(401,{ok:false,error:'Invalid username or password.'});
    const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
    const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
    if(!key)throw Object.assign(new Error('Server-only Supabase service role key is not configured.'),{status:503});const store=client(url,key,username);
    const stored=await store.from('admin_credentials').select('password_hash').eq('username',username).maybeSingle();
    if(stored.error)throw Object.assign(new Error('Password store unavailable.'),{status:503});
    let user=meta;
    if(stored.data?.password_hash){
      if(!verifyPasswordHash(password,stored.data.password_hash))throw Object.assign(new Error('Invalid username or password.'),{status:401});
    }else{
      user=authenticateAdmin(username,password);
      const boot=await store.from('admin_credentials').insert({username,password_hash:hashPassword(password)});
      if(boot.error)throw Object.assign(new Error('Password store could not be initialized.'),{status:503});
    }
    const admin=user;
    try{
      const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();
      const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();
      await audit({admin,supabase:client(url,key,user.username)},'admin_enter',{method:'password'});
    }catch(_e){}
    return new Response(JSON.stringify({ok:true,admin}),{status:200,headers:{'Content-Type':'application/json','Cache-Control':'no-store','Set-Cookie':sessionCookie(user.username)}});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin login failed'});}
}
