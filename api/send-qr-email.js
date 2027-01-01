import nodemailer from 'nodemailer';
import { response,identifyAdmin,audit } from './_admin.js';

const replaceAll=(text,values)=>String(text||'').replace(/\{\{(name|master_id|email)\}\}/g,(_,k)=>values[k]??'');

export default async function handler(request){
  if(request.method!=='POST') return response(405,{ok:false,error:'POST required'});
  try{
    const body=await request.json().catch(()=>({}));
    const ctx=await identifyAdmin(request,body.username);
    const ids=Array.isArray(body.queue_ids)?[...new Set(body.queue_ids.map(String))]:[];
    if(!ids.length) return response(400,{ok:false,error:'No queue records selected'});
    const s=ctx.supabase;
    if(!s) return response(503,{ok:false,error:'Supabase server connection is not configured.'});
    const settings=await s.from('system_settings').select('key,value_json').in('key',['gmail_sender','gmail_app_password','public_base_url']);
    if(settings.error) throw settings.error;
    const map=Object.fromEntries((settings.data||[]).map(x=>[x.key,x.value_json]));
    const sender=String(process.env.GMAIL_SENDER||map.gmail_sender?.email||map.gmail_sender||'').trim();
    const pass=String(process.env.GMAIL_APP_PASSWORD||map.gmail_app_password?.password||map.gmail_app_password||'').trim();
    if(!sender||!pass) throw new Error('Gmail sender credentials are not configured on the server.');
    const transporter=nodemailer.createTransport({service:'gmail',auth:{user:sender,pass}});
    const base=String(process.env.PUBLIC_BASE_URL||map.public_base_url?.url||map.public_base_url||'https://epistemevmch.in').trim().replace(/\/$/,'');
    const rows=await s.from('qr_gmail_queue').select('id,master_id,recipient_email,subject,body_html,qr_credential_id').in('id',ids);
    if(rows.error) throw rows.error;
    const results=[];
    for(const row of rows.data||[]){
      try{
        const person=await s.from('master_registrations').select('full_name,email').eq('master_id',row.master_id).maybeSingle();
        if(person.error) throw person.error;
        const name=person.data?.full_name||row.master_id;
        const email=person.data?.email||row.recipient_email;
        if(!email) throw new Error('Recipient email is missing.');
        const cred=await s.from('qr_credentials').select('token,sent_count').eq('id',row.qr_credential_id).maybeSingle();
        if(cred.error) throw cred.error;
        if(!cred.data?.token) throw new Error('QR credential is unavailable for '+row.master_id+'.');
        const qrLink=base+'/master-qr.html?token='+encodeURIComponent(String(cred.data.token));
        const values={name,master_id:row.master_id,email};
        const html=replaceAll(row.body_html,values);
        const sent=await transporter.sendMail({
          from:sender,to:email,subject:replaceAll(row.subject,values),
          text:replaceAll(row.body_html,values)+'\n\nOpen your private QR: '+qrLink+'\nKeep this link private.',
          html:'<div style="font-family:Arial,sans-serif;white-space:pre-wrap">'+html+'</div><p><a href="'+qrLink+'" style="display:inline-block;padding:14px 20px;background:#8cff9e;color:#061008;text-decoration:none;font-weight:700;border-radius:8px">OPEN PRIVATE QR</a></p><p>Keep this link private and show the QR only to an authorised EXCELSIOR\'27 admin.</p>'
        });
        const updated=await s.from('qr_gmail_queue').update({status:'sent',sent_at:new Date().toISOString(),error_message:null}).eq('id',row.id);
        if(updated.error) throw updated.error;
        await s.from('qr_credentials').update({last_sent_at:new Date().toISOString(),sent_count:Number(cred.data.sent_count||0)+1}).eq('id',row.qr_credential_id);
        results.push({id:row.id,messageId:sent.messageId,status:'sent'});
      }catch(rowError){
        const detail=String(rowError?.message||'Gmail delivery failed');
        await s.from('qr_gmail_queue').update({status:'failed',error_message:detail}).eq('id',row.id);
        results.push({id:row.id,status:'failed',error:detail});
      }
    }
    await audit(ctx,'qr_email_delivery_attempt',{count:results.length,failed:results.filter(x=>x.status==='failed').length});
    return response(200,{ok:true,data:results,failed:results.filter(x=>x.status==='failed').length});
  }catch(e){
    return response(e.status||500,{ok:false,error:e.message||'QR email failed'});
  }
}
