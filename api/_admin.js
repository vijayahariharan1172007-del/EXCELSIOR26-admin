import { createClient } from '@supabase/supabase-js';
import crypto from 'node:crypto';

const SESSION_COOKIE='exc26_admin_session';
const SESSION_TTL=8*60*60;
function secret(){const value=String(process.env.ADMIN_SESSION_SECRET||process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();if(value.length<32)throw new Error('ADMIN_SESSION_SECRET must be configured with at least 32 characters.');return value}
function sign(value){return crypto.createHmac('sha256',secret()).update(value).digest('base64url')}
function issueSession(email){const payload=Buffer.from(JSON.stringify({e:email,x:Math.floor(Date.now()/1000)+SESSION_TTL})).toString('base64url');return payload+'.'+sign(payload)}
function parseCookies(request){return Object.fromEntries(String(request.headers.get('cookie')||'').split(';').map(x=>x.trim()).filter(Boolean).map(x=>{const i=x.indexOf('=');return i<0?[x,'']:[x.slice(0,i),decodeURIComponent(x.slice(i+1))]}))}
export function sessionCookie(email){return SESSION_COOKIE+'='+encodeURIComponent(issueSession(email))+'; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age='+SESSION_TTL}
export function clearSessionCookie(){return SESSION_COOKIE+'=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0'}
export function client(url,key,operator=''){return createClient(url,key,{auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false},global:{headers:operator?{'x-operator':operator}:{}}});}
export function response(status,body,headers={}){return new Response(JSON.stringify(body),{status,headers:{'Content-Type':'application/json','Cache-Control':'no-store',...headers}});}
function env(){const url=String(process.env.SUPABASE_URL||'https://rhglnkldrydvrfnrxirg.supabase.co').trim();const key=String(process.env.SUPABASE_SERVICE_ROLE_KEY||process.env.SUPABASE_SECRET_KEY||'').trim();if(!url||!key)throw new Error('Supabase server connection is not configured.');return{url,key};}
export async function identifyAdmin(request,username){
 const cookies=parseCookies(request),token=cookies[SESSION_COOKIE];if(!token)throw Object.assign(new Error('Admin login required.'),{status:401});
 const [payload,sig]=String(token).split('.');if(!payload||!sig)throw Object.assign(new Error('Invalid admin session.'),{status:401});
 const expected=sign(payload),a=Buffer.from(sig),b=Buffer.from(expected);if(a.length!==b.length||!crypto.timingSafeEqual(a,b))throw Object.assign(new Error('Invalid admin session.'),{status:401});
 let data;try{data=JSON.parse(Buffer.from(payload,'base64url').toString('utf8'))}catch{throw Object.assign(new Error('Invalid admin session.'),{status:401})}
 if(!data?.e||Number(data.x||0)<Math.floor(Date.now()/1000))throw Object.assign(new Error('Admin session expired. Please log in again.'),{status:401});
 const c=env(),s=client(c.url,c.key,String(data.e));const email=String(data.e).trim().toLowerCase();
 if(username&&String(username).trim().toLowerCase()!==email)throw Object.assign(new Error('Admin session/operator mismatch.'),{status:401});
 const q=await s.from('admin_accounts').select('id,email,display_name,enabled').eq('email',email).eq('enabled',true).maybeSingle();
 if(q.error)throw Object.assign(new Error('Admin access could not be verified.'),{status:503});
 if(!q.data)throw Object.assign(new Error('This administrator account is disabled or no longer exists.'),{status:401});
 const owner=String(process.env.ADMIN_OWNER_EMAIL||'vijayahariharan1172007@gmail.com').trim().toLowerCase();
 const admin={username:email,display_name:q.data.display_name||email,role:email===owner?'owner':'admin',email:q.data.email,phone:'',id:q.data.id,enabled:true};
 return{admin,supabase:s,role:admin.role};
}
export async function audit(ctx,action,meta={}){if(!ctx?.supabase)return;try{const write=ctx.supabase.from('admin_audit').insert({admin_phone:ctx.admin.phone||'',actor_name:ctx.admin.display_name||'',actor_email:ctx.admin.email||'',action,meta:{...meta,username:ctx.admin.username||null}});await Promise.race([write,new Promise(resolve=>setTimeout(resolve,1500))]).catch(()=>{});}catch{}}
export function methodGuard(request,method='POST'){if(request.method!==method)return response(405,{ok:false,error:method+' required'});return null;}
