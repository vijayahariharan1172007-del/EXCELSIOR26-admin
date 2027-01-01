import nodemailer from 'nodemailer';
import crypto from 'node:crypto';

import { response,identifyAdmin,audit } from './_admin.js';

const replaceAll=(text,values)=>String(text||'').replace(/{{(name|master_id|email)}}/g,(_,k)=>values[k]??'');
function readSetting(value){
  if(value&&typeof value==='object'&&value.encrypted===true){
    const encryptionSecret=String(process.env.CONFIG_ENCRYPTION_SECRET||'').trim();
    if(!encryptionSecret)throw new Error('CONFIG_ENCRYPTION_SECRET is required to read encrypted Gmail settings.');
    try{const key=crypto.createHash('sha256').update(encryptionSecret).digest();const decipher=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(value.iv,'base64url'));decipher.setAuthTag(Buffer.from(value.tag,'base64url'));return Buffer.concat([decipher.update(Buffer.from(value.data,'base64url')),decipher.final()]).toString('utf8')}catch{throw new Error('Unable to decrypt Gmail settings. Check CONFIG_ENCRYPTION_SECRET.')}
  }
  if(value&&typeof value==='object')return value.value??value.secret??value;
  return value;
}
async function signQrView(s,masterId){
  const row=await s.from('system_settings').select('value_json').eq('key','email_verification_secret').maybeSingle();
  if(row.error)throw row.error;
  let secret=row.data?.value_json;
  if(secret&&typeof secret==='object'&&secret.encrypted===true){
    const encryptionSecret=String(process.env.CONFIG_ENCRYPTION_SECRET||'').trim();
    if(!encryptionSecret)throw new Error('CONFIG_ENCRYPTION_SECRET is required to read the shared QR signing secret.');
    try{
      const key=crypto.createHash('sha256').update(encryptionSecret).digest();
      const decipher=crypto.createDecipheriv('aes-256-gcm',key,Buffer.from(secret.iv,'base64url'));
      decipher.setAuthTag(Buffer.from(secret.tag,'base64url'));
      secret=Buffer.concat([decipher.update(Buffer.from(secret.data,'base64url')),decipher.final()]).toString('utf8');
    }catch{throw new Error('Unable to decrypt the public website QR signing secret. Check CONFIG_ENCRYPTION_SECRET.');}
  }else if(secret&&typeof secret==='object')secret=secret.value??secret.secret??'';
  secret=String(secret||process.env.EMAIL_VERIFICATION_SECRET||'').trim();
  if(!secret)throw new Error('EMAIL_VERIFICATION_SECRET is not configured in the public website or admin environment.');
  const payload=Buffer.from(JSON.stringify({kind:'qr-view',masterId:String(masterId),exp:Date.now()+30*24*60*60*1000,nonce:crypto.randomBytes(12).toString('hex')})).toString('base64url');
  const signature=crypto.createHmac('sha256',secret).update(payload).digest('base64url');
  return payload+'.'+signature;
}

export default async function handler(request){
  if(request.method!=='POST') return response(405,{ok:false,error:'POST required'});
  try{
    const body=await request.json().catch(()=>({}));
    const ctx=await identifyAdmin(request,body.username);
    const ids=Array.isArray(body.queue_ids)?body.queue_ids.map(String):[];
    if(!ids.length) return response(400,{ok:false,error:'No queue records selected'});
    const s=ctx.supabase;
    const settings=await s.from('system_settings').select('key,value_json').in('key',['gmail_sender','gmail_app_password','public_base_url']);
    if(settings.error) throw settings.error;
    const map=Object.fromEntries((settings.data||[]).map(x=>[x.key,x.value_json]));
    const sender=String(process.env.GMAIL_SENDER||readSetting(map.gmail_sender?.email??map.gmail_sender)||'').trim();
    const pass=String(process.env.GMAIL_APP_PASSWORD||readSetting(map.gmail_app_password?.password??map.gmail_app_password)||'').trim();
    if(!sender||!pass) throw new Error('Gmail sender credentials are not configured on the server.');
    const transporter=nodemailer.createTransport({service:'gmail',auth:{user:sender,pass}});
    const base=String(process.env.PUBLIC_BASE_URL||readSetting(map.public_base_url?.url??map.public_base_url)||'https://marklxxxvi.netlify.app').trim().replace(/\/+$/,'');
    const rows=await s.from('qr_gmail_queue').select('id,master_id,recipient_email,subject,body_html,qr_credential_id').in('id',ids);
    if(rows.error) throw rows.error;
    const results=[];
    for(const row of rows.data||[]){
      const person=await s.from('master_registrations').select('full_name,email').eq('master_id',row.master_id).maybeSingle();
      if(person.error) throw person.error;
      const name=person.data?.full_name||row.master_id,email=person.data?.email||row.recipient_email;
      const cred=await s.from('qr_credentials').select('token').eq('id',row.qr_credential_id).maybeSingle();
      if(cred.error) throw cred.error;
      if(!cred.data?.token)throw new Error('QR secret key is not available for '+row.master_id+'.');
      const view=await signQrView(s,row.master_id);const qrLink=base+'/qr-code.html?view='+encodeURIComponent(view);
      const html=replaceAll(row.body_html,{name,master_id:row.master_id,email});
      const mail=await transporter.sendMail({from:sender,to:email,subject:replaceAll(row.subject,{name,master_id:row.master_id,email}),text:replaceAll(row.body_html,{name,master_id:row.master_id,email})+"\n\nOpen your private QR: "+qrLink+"\nKeep this link private.",html:`<div style="font-family:Arial,sans-serif;white-space:pre-wrap">${html}</div><p><a href="${qrLink}" style="display:inline-block;padding:14px 20px;background:#8cff9e;color:#061008;text-decoration:none;font-weight:700;border-radius:8px">OPEN PRIVATE QR</a></p><p>Keep this link private and show the QR only to an authorised EXCELSIOR'27 admin.</p>`})
      await s.from('qr_gmail_queue').update({status:'sent',sent_at:new Date().toISOString(),error_message:null}).eq('id',row.id);
      await s.from('qr_credentials').update({last_sent_at:new Date().toISOString(),sent_count:(cred.data?.sent_count||0)+1}).eq('id',row.qr_credential_id);
      results.push({id:row.id,messageId:mail.messageId,status:'sent'});
    }
    await audit(ctx,'qr_email_sent',{count:results.length});
    return response(200,{ok:true,data:results});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'QR email failed'});}
}
