import { identifyAdmin, audit, response, methodGuard } from './_admin.js';

export async function POST(request){
  const bad=methodGuard(request); if(bad) return bad;
  try{
    const body=await request.json().catch(()=>({}));
    const ctx=await identifyAdmin(request,body.username);
    if(!ctx.supabase) return response(503,{ok:false,error:'Admin database connection is not configured.'});
    const s=ctx.supabase;
    const names=['master_registrations','event_registrations','abstract_submissions','qr_verifications'];
    const counts=await Promise.all(names.map(table=>s.from(table).select('id',{count:'exact',head:true})));
    const failed=counts.find(x=>x.error);if(failed)throw failed.error;
    const events=await s.from('event_registrations').select('event,event_key,status,payment_status').limit(1000);
    if(events.error)throw events.error;
    await audit(ctx,'overview_view',{});
    return response(200,{ok:true,counts:counts.map(x=>x.count||0),events:events.data||[],admin:ctx.admin});
  }catch(e){return response(e.status||500,{ok:false,error:e.message||'Admin overview failed'});}
}
