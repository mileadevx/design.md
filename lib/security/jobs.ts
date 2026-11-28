import * as fs from 'node:fs';
import * as path from 'node:path';
import { randomUUID } from 'node:crypto';
import { registerJobRoot, unregisterJobRoot } from './quota';

const TTL = 24 * 60 * 60 * 1000;
const MAX_JOB_BYTES = 128 * 1024 * 1024;
const MAX_TOTAL_BYTES = 768 * 1024 * 1024;
export const root = path.resolve(process.env.DESIGNMD_OUTPUT_DIR || path.join(process.cwd(), 'output'));
const stateRoot = path.resolve(process.env.DESIGNMD_STATE_DIR || path.join(process.cwd(), '.designmd-state'));
const MAX_JOBS = 12;
const MAX_STATE_BYTES = 65536;
const PRUNE_INTERVAL = 10 * 60 * 1000;
const LOCK_STALE = 10_000;
const LOCK_WAIT = 600;
const LOCK_STEP = 15;
export const jobIdPattern = /^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/;
const known = new Set(['tokens.json','regenerated-ramp.json','tailwind.css','shadcn-theme.css','shadcn-omit-reason.md','preview.html','proof.html','report.html','DESIGN.md','prompts/universal.md','extraction-report.json','proof-data.json','proof-summary.json']);
export function artifactName(name: string): boolean {
  // Both arms need the dot-segment guard: without the parentheses a `..`
  // segment in a known name would pass and escape the job root when served.
  return (known.has(name) || /^screenshots\/(?:[a-zA-Z0-9_-]+\/)?[a-zA-Z0-9_.-]+\.png$/.test(name)) && !name.split('/').some(x=>x.startsWith('.') || x.includes('..'));
}
function ensureDir(dir: string) {
  fs.mkdirSync(dir,{recursive:true,mode:0o700});
  if (fs.realpathSync(dir)!==dir || !fs.lstatSync(dir).isDirectory()) throw new Error('Unsafe storage root');
}
export interface Manifest {owner:string; expires:number; files:string[]}
function manifest(dir: string): Manifest | null {
  try {
    const f=path.join(dir,'.manifest.json');
    if (!fs.lstatSync(f).isFile() || fs.lstatSync(f).size>65536) return null;
    const data=JSON.parse(fs.readFileSync(f,'utf8'));
    return typeof data.owner==='string' && typeof data.expires==='number' && Array.isArray(data.files) && data.files.every((n:unknown)=>typeof n==='string'&&artifactName(n))?data:null;
  } catch {return null;}
}
function scan(dir:string,prefix=''): {files:string[];bytes:number} {
  const files:string[]=[];let bytes=0;
  for(const e of fs.readdirSync(dir,{withFileTypes:true})){
    const name=prefix+e.name;
    const p=path.join(dir,e.name);
    if(e.isSymbolicLink())throw new Error('Symlink in job storage');
    if(e.isDirectory()){
      const child=scan(p,name+'/');bytes+=child.bytes;files.push(...child.files);
    } else if(e.isFile()){
      bytes+=fs.statSync(p).size;if(artifactName(name))files.push(name);
    } else throw new Error('Unexpected file type');
    if(bytes>MAX_JOB_BYTES||files.length>256)throw new Error('Artifact budget exceeded');
  }
  return {files,bytes};
}
export function prune() {
  ensureDir(root);
  let bytes=0,count=0;
  for(const entry of fs.readdirSync(root,{withFileTypes:true})){
    if(!entry.isDirectory()||!jobIdPattern.test(entry.name))continue;
    const dir=path.join(root,entry.name);
    const m=manifest(dir);
    if(!m || m.expires<=Date.now()){fs.rmSync(dir,{recursive:true,force:true});continue;}
    bytes+=scan(dir).bytes;count++;
  }
  if(count>=MAX_JOBS||bytes+MAX_JOB_BYTES>MAX_TOTAL_BYTES)throw new Error('Storage capacity reached');
}
// Disk must be reclaimed while idle: admission is not the only path that frees space.
const pruneTimer=setInterval(()=>{try{prune();}catch{/* capacity or io error: retried on the next tick */}},PRUNE_INTERVAL);
pruneTimer.unref();
const lockFile=path.join(stateRoot,'admit.lock');
const sleepCell=new Int32Array(new SharedArrayBuffer(4));
function alive(pid:number): boolean {
  try{process.kill(pid,0);return true;}catch(e){return (e as NodeJS.ErrnoException).code==='EPERM';}
}
function breakStale(): void {
  dropLock((grave,raw)=>{
    let pid=0,at=0;
    try{
      const held=JSON.parse(raw) as {pid?:unknown;at?:unknown};
      if(Number.isSafeInteger(held.pid))pid=held.pid as number;
      if(Number.isSafeInteger(held.at))at=held.at as number;
    }catch{at=fs.statSync(grave).mtimeMs;} // half-written lock: fall back to its age
    return Date.now()-at>LOCK_STALE||(pid>0&&!alive(pid));
  });
}
// Break atomically: rename makes exactly one taker win, and link restores the file
// when it turns out to be live, so a breaker never deletes a lock it did not judge.
function dropLock(dead:(grave:string,raw:string)=>boolean): void {
  const grave=lockFile+'.'+randomUUID();
  try{fs.renameSync(lockFile,grave);}catch{return;}
  let drop=false,raw='';
  try{raw=fs.readFileSync(grave,'utf8');drop=dead(grave,raw);}catch{/* unreadable: treat as live */}
  if(drop)return fs.rmSync(grave,{force:true});
  try{fs.linkSync(grave,lockFile);}
  catch{try{fs.writeFileSync(lockFile,raw,{mode:0o600,flag:'wx'});}catch{/* a newer lock exists */}}
  fs.rmSync(grave,{force:true});
}
// Admission must be atomic across worker processes sharing this volume, so the
// guard is an exclusive-create lock file, not module state. Fail closed: never
// enter the critical section without holding the lock.
function lock(): string {
  ensureDir(stateRoot);
  const token=randomUUID(),deadline=Date.now()+LOCK_WAIT;
  for(;;){
    try{
      const fd=fs.openSync(lockFile,'wx',0o600);
      try{fs.writeSync(fd,JSON.stringify({pid:process.pid,at:Date.now(),token}));}finally{fs.closeSync(fd);}
      return token;
    }catch(e){
      if((e as NodeJS.ErrnoException).code!=='EEXIST')throw e;
    }
    breakStale();
    if(Date.now()>deadline)throw new Error('Storage busy');
    Atomics.wait(sleepCell,0,0,LOCK_STEP);
  }
}
function unlock(token:string): void {
  // Only drop the lock we took: a critical section that outlived LOCK_STALE may
  // already have been broken and re-taken by another process.
  dropLock((_grave,raw)=>{try{return (JSON.parse(raw) as {token?:unknown}).token===token;}catch{return false;}});
}
function readStarts(state:string): number[] {
  let fd:number;
  try{fd=fs.openSync(state,'r');}
  catch(e){if((e as NodeJS.ErrnoException).code==='ENOENT')return [];throw e;}
  try{
    // Absent file means no admission yet. Anything present but unreadable fails
    // closed: treating it as empty would hand out a fresh daily quota.
    const stat=fs.fstatSync(fd);
    if(!stat.isFile()||stat.size>MAX_STATE_BYTES)throw new Error('Invalid quota state');
    const buf=Buffer.alloc(MAX_STATE_BYTES+1);
    let len=0,n=0;
    while(len<buf.length&&(n=fs.readSync(fd,buf,len,buf.length-len,len))>0)len+=n;
    if(len>MAX_STATE_BYTES)throw new Error('Invalid quota state');
    let data:unknown;
    try{data=JSON.parse(buf.toString('utf8',0,len));}catch{throw new Error('Invalid quota state');}
    if(!Array.isArray(data)||!data.every(x=>typeof x==='number'&&Number.isSafeInteger(x)))throw new Error('Invalid quota state');
    return data as number[];
  }finally{fs.closeSync(fd);}
}
let active=false;
export function admit(owner:string): {id:string;dir:string;publish:()=>void;release:()=>void}|null {
  // One active job per process; other processes are serialised by the lock file.
  if(active)return null;
  let published=false,released=false;
  const token=lock();
  let id:string,dir:string;
  try{
    ensureDir(stateRoot);
    const state=path.join(stateRoot,'starts.json');
    const now=Date.now();
    const starts=readStarts(state).filter(t=>t>now-TTL);
    if(starts.length>=MAX_JOBS)return null;
    prune();
    id=randomUUID();dir=path.join(root,id);
    fs.mkdirSync(dir,{mode:0o700});
    registerJobRoot(dir);
    try {
      const temp=path.join(stateRoot,id+'.tmp');
      fs.writeFileSync(temp,JSON.stringify([...starts,now]),{mode:0o600,flag:'wx'});
      fs.renameSync(temp,state);
    } catch(e){fs.rmSync(dir,{recursive:true,force:true});throw e;}
    active=true;
  } finally {unlock(token);}
  return {id,dir,publish(){
    const {files}=scan(dir);
    fs.writeFileSync(path.join(dir,'.manifest.json'),JSON.stringify({owner,expires:Date.now()+TTL,files}),{mode:0o600,flag:'wx'});
    published=true;
  },release(){
    if(released)return;released=true;
    try{if(!published)fs.rmSync(dir,{recursive:true,force:true});}
    finally{unregisterJobRoot(dir);active=false;}
  }};
}
export function ownedArtifact(owner:string,id:string,name:string):string|null {
  if(!jobIdPattern.test(id)||!artifactName(name))return null;
  const dir=path.join(root,id);
  try{
    if(fs.realpathSync(dir)!==dir)return null;
    const m=manifest(dir);
    if(!m||m.owner!==owner||m.expires<=Date.now()||!m.files.includes(name))return null;
    return path.join(dir,name);
  }catch{return null;}
}
