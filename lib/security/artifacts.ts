import * as fs from 'node:fs';
import * as path from 'node:path';
const types:Record<string,string>={'.html':'text/html; charset=utf-8','.png':'image/png','.json':'application/json; charset=utf-8','.md':'text/markdown; charset=utf-8','.css':'text/css; charset=utf-8'};
export const artifactCsp = "sandbox; default-src 'none'; script-src 'none'; style-src 'unsafe-inline'; img-src data:; font-src 'none'; connect-src 'none'; form-action 'none'; base-uri 'none'; frame-ancestors 'self'";
const MAX_BYTES = 24*1024*1024;
const CHUNK = 64*1024;
// Segment-boundary test: a bare startsWith would let /base-evil match /base.
function inside(base:string,target:string):boolean{return target===base||target.startsWith(base+path.sep);}
export function serveArtifact(root:string,file:string):Response {
  let fd:number|undefined;
  try{
    const base=fs.realpathSync(root);
    const resolved=fs.realpathSync(file);
    // realpath resolves every ancestor, so a symlinked parent outside base fails containment here.
    if(!inside(base,resolved)||resolved!==file)return new Response('Not found',{status:404});
    const ext=path.extname(file);
    if(!types[ext])return new Response('Not found',{status:404});
    fd=fs.openSync(resolved,fs.constants.O_RDONLY|fs.constants.O_NOFOLLOW|fs.constants.O_NONBLOCK);
    const stat=fs.fstatSync(fd);
    // fstat the descriptor, not the path: hardlinks, FIFOs, sockets and devices would pass a path check, and a FIFO would hang the read.
    if(!stat.isFile()||stat.nlink!==1||stat.size>MAX_BYTES)return new Response('Not found',{status:404});
    const buf=Buffer.allocUnsafe(CHUNK),chunks:Buffer[]=[];
    let total=0;
    for(;;){
      const read=fs.readSync(fd,buf,0,CHUNK,null);
      if(read===0)break;
      total+=read;
      // Cap enforced during the read too, so a file that grows after fstat cannot stream in full.
      if(total>MAX_BYTES)return new Response('Not found',{status:404});
      chunks.push(Buffer.from(buf.subarray(0,read)));
    }
    const data=Buffer.concat(chunks,total);
    const inline=ext==='.html'||ext==='.png';
    return new Response(new Uint8Array(data),{headers:{
      'content-type':types[ext],'content-length':String(data.length),
      'content-disposition':(inline?'inline':'attachment')+'; filename="'+path.basename(file).replace(/[^a-zA-Z0-9_.-]/g,'_')+'"',
      'cache-control':'private, no-store','x-content-type-options':'nosniff',
      'content-security-policy':artifactCsp,'referrer-policy':'no-referrer',
      'cross-origin-resource-policy':'same-origin',
    }});
  }catch{return new Response('Not found',{status:404});}
  finally{if(fd!==undefined)fs.closeSync(fd);}
}
