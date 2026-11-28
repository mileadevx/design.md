import { normalizeUrl } from '../url-resolver';
export interface SafeRequest {url:string;maxPages:number;noDarkMode:boolean;withPhase3:boolean}

// The single URL trust boundary shared by the API route and the CLI. Both
// entry points must reject the same inputs: anything that survives here is
// handed to Chromium through the egress proxy, which cannot see the
// original URL (CONNECT is opaque), so this is the only place a policy
// decision about the target is possible.
export function canonicalizePublicUrl(raw:string):string {
  // Tested against the raw string, not raw.trim(): `new URL` silently strips
  // leading/trailing C0 controls and tabs, so trimming first would let
  // "https://host/\n" through and permit log-line forgery downstream.
  if(typeof raw!=='string'||raw.length>2048||/[\x00-\x20\x7f]/.test(raw))throw new Error('Invalid URL');
  const normalized=normalizeUrl(raw);
  if(!normalized)throw new Error('Invalid URL');
  const url=new URL(normalized);
  if(url.protocol!=='https:'||url.username||url.password||url.search||url.hash||url.port&&url.port!=='443'||!url.hostname.includes('.')||url.hostname.endsWith('.local')||url.hostname.endsWith('.internal'))throw new Error('Public HTTPS URL without credentials, query or fragment required');
  return url.href;
}

// Canonicalise a batch, rejecting the whole batch on the first bad entry.
// Used by the CLI so it cannot bypass the policy above.
export function canonicalizePublicUrls(raws:readonly string[]):string[] {
  return raws.map(canonicalizePublicUrl);
}

// Log/report-safe rendering of a URL. Drops userinfo, query and fragment so
// captured credentials and token-bearing query strings never reach stdout,
// diagnostics or the evidence ledger. Best-effort: never throws, because it
// runs on error paths. Unparseable input collapses to a constant so a
// malformed value cannot smuggle its original text through.
export function redactUrl(raw:string):string {
  if(typeof raw!=='string'||!raw)return '<empty-url>';
  const cleaned=raw.replace(/[\x00-\x1f\x7f]/g,'');
  try {
    const url=new URL(/^https?:\/\//i.test(cleaned)?cleaned:`https://${cleaned}`);
    url.username='';url.password='';url.search='';url.hash='';
    return url.href;
  } catch {
    return '<invalid-url>';
  }
}

export function parseExtraction(input:unknown):SafeRequest {
  if(!input||typeof input!=='object'||Array.isArray(input))throw new Error('Invalid request');
  const b=input as Record<string,unknown>;
  if(typeof b.url!=='string')throw new Error('Invalid URL');
  if(Object.keys(b).some(k=>!['url','maxPages','noInteraction','noDarkMode','withPhase3'].includes(k)))throw new Error('Unknown option');
  const href=canonicalizePublicUrl(b.url);
  const maxPages=b.maxPages??5;
  if(typeof maxPages!=='number'||!Number.isInteger(maxPages)||maxPages<1||maxPages>8)throw new Error('Invalid page limit');
  for(const k of ['noInteraction','noDarkMode','withPhase3'])if(b[k]!==undefined&&typeof b[k]!=='boolean')throw new Error('Invalid option');
  if(b.noInteraction===false)throw new Error('Interactive extraction is disabled');
  return {url:href,maxPages,noDarkMode:b.noDarkMode===true,withPhase3:b.withPhase3!==false};
}
// The extraction deadline only starts once the body is parsed, so a client
// that opens a body and then stalls would hold a request slot forever. Falls
// back to the default on any malformed override so the bound can only be
// tightened, never removed.
function bodyReadDeadlineMs():number{
  const raw=process.env.DESIGNMD_BODY_READ_DEADLINE_MS;
  if(!raw||!/^\d+$/.test(raw))return 10_000;
  const ms=Number(raw);
  return ms>0?ms:10_000;
}
export async function readSmallJson(req:Request):Promise<unknown>{
  if(!req.headers.get('content-type')?.toLowerCase().startsWith('application/json')||!req.body)throw new Error('JSON required');
  const reader=req.body.getReader();
  const decoder=new TextDecoder('utf-8',{fatal:true});
  let bytes=0,text='',timer:ReturnType<typeof setTimeout>|undefined;
  const drain=async()=>{
    for(;;){
      const {value,done}=await reader.read();if(done)return;
      bytes+=value.byteLength;if(bytes>8192)throw new Error('Body too large');
      text+=decoder.decode(value,{stream:true});
    }
  };
  const deadline=new Promise<never>((_,reject)=>{
    timer=setTimeout(()=>reject(new Error('Body read timeout')),bodyReadDeadlineMs());
  });
  try{
    // Bounds the whole body, not each chunk: a slow drip is the same attack.
    await Promise.race([drain(),deadline]);
    return JSON.parse(text+decoder.decode());
  }finally{
    clearTimeout(timer);
    try{await reader.cancel();}catch{}
    try{reader.releaseLock();}catch{}
  }
}
