import { createClient } from 'npm:@supabase/supabase-js@2.49.8';

const allowed = new Set(['https://playkithunter.com','https://www.playkithunter.com','http://localhost','https://localhost','capacitor://localhost']);
Deno.serve(async (req: Request) => {
  const origin = req.headers.get('origin') || '';
  const cors = {
    'Access-Control-Allow-Origin': allowed.has(origin) ? origin : 'https://playkithunter.com',
    'Access-Control-Allow-Headers': 'authorization, x-client-info, apikey, content-type',
    'Access-Control-Allow-Methods': 'POST, OPTIONS',
    'Vary': 'Origin', 'Cache-Control': 'no-store',
    'Content-Type': 'application/json'
  };
  const reply = (status: number, message: string) => new Response(JSON.stringify({message}),{status,headers:cors});
  if (origin && !allowed.has(origin)) return reply(403,'Origin not allowed');
  if (req.method === 'OPTIONS') return new Response(null,{status:204,headers:cors});
  if (req.method !== 'POST') return reply(405,'Method not allowed');
  const token = req.headers.get('authorization')?.match(/^Bearer (\S+)$/i)?.[1];
  if (!token) return reply(401,'Sign in first');
  const url=Deno.env.get('SUPABASE_URL')!;
  const opts={auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false}};
  const service=createClient(url,Deno.env.get('SUPABASE_SERVICE_ROLE_KEY')!,opts);
  const verifier=createClient(url,Deno.env.get('SUPABASE_ANON_KEY')!,opts);
  let verifiedToken: string|undefined;
  try {
    const {data: identity,error: identityError}=await service.auth.getUser(token);
    const user=identity?.user;
    if(identityError||!user?.email||!user.email_confirmed_at) return reply(401,'Verified sign-in required');
    if(user.factors?.some(f=>f.status==='verified')) {
      const payload=JSON.parse(atob(token.split('.')[1].replace(/-/g,'+').replace(/_/g,'/')));
      if(payload.aal!=='aal2') return reply(403,'Complete two-factor authentication first');
    }
    // Never accept a user ID or email from the request.
    if(Number(req.headers.get('content-length')||0)>8192) return reply(413,'Request too large');
    const body=await req.json();
    if(body.confirmation!=='DELETE' || typeof body.password!=='string' || !body.password || body.password.length>1024) return reply(400,'Password and DELETE confirmation required');
    const {data: verified,error: passwordError}=await verifier.auth.signInWithPassword({email:user.email,password:body.password});
    body.password='';
    verifiedToken=verified?.session?.access_token;
    if(passwordError||verified?.user?.id!==user.id||!verifiedToken) return reply(403,'Password verification failed');
    // Freeze new uploads, clean storage via its API, then cascade account and game data.
    const started=await service.rpc('safety_begin_deletion',{p_user:user.id});
    if(started.error) return reply(503,'Could not start account deletion. Please try again or contact support.');
    for(let page=0;page<100;page++) {
      const {data: rows,error}=await service.rpc('safety_deletion_paths',{p_user:user.id});
      if(error) return reply(503,'Deletion incomplete. Please retry or contact support.');
      if(!rows?.length) break;
      const removed=await service.storage.from('hunter-gallery').remove(rows.map((r:{object_path:string})=>r.object_path));
      if(removed.error) return reply(503,'Deletion incomplete. Please retry or contact support.');
      if(page===99) return reply(503,'More files remain. Please retry or contact support.');
    }
    const deleted=await service.auth.admin.deleteUser(user.id,false);
    if(deleted.error) return reply(503,'Account deletion incomplete. Please retry or contact support.');
    verifiedToken=undefined;
    return reply(200,'Account permanently deleted.');
  } catch {
    return reply(503,'Account deletion could not be completed. Please retry or contact support.');
  } finally {
    if(verifiedToken) await service.auth.admin.signOut(verifiedToken,'local').catch(()=>{});
  }
});
