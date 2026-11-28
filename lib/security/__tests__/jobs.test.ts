import { describe,it,expect,vi,afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { randomUUID } from 'node:crypto';

// Mirrors the module-private quota constants; the file itself is the contract.
const MAX_JOBS=12;
const dirs:string[]=[];
const tmp=():string=>{const d=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'jobs-')));dirs.push(d);return d;};
// root/stateRoot resolve once at import, so env must be set before a fresh module load.
async function load(){
  const out=tmp(),state=tmp();
  vi.resetModules();
  vi.stubEnv('DESIGNMD_OUTPUT_DIR',out);
  vi.stubEnv('DESIGNMD_STATE_DIR',state);
  return {out,state,jobs:await import('../jobs')};
}
function job(root:string,expires:number,bytes=0){
  const id=randomUUID(),dir=path.join(root,id);
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir,'tokens.json'),'{}');
  fs.writeFileSync(path.join(dir,'.manifest.json'),JSON.stringify({owner:'o',expires,files:['tokens.json']}));
  if(bytes)fs.truncateSync(path.join(dir,'tokens.json'),bytes);
  return {id,dir};
}
afterEach(()=>{vi.unstubAllEnvs();for(const d of dirs.splice(0))fs.rmSync(d,{recursive:true,force:true});});

describe('admit',()=>{
  it('admits a job and records it in the quota state',async()=>{
    const {out,state,jobs}=await load();
    const j=jobs.admit('s1');
    expect(j).not.toBeNull();
    expect(jobs.jobIdPattern.test(j!.id)).toBe(true);
    expect(fs.existsSync(j!.dir)).toBe(true);
    const starts=JSON.parse(fs.readFileSync(path.join(state,'starts.json'),'utf8'));
    expect(starts).toHaveLength(1);
    expect(starts[0]).toBeGreaterThan(Date.now()-5000);
    j!.publish();
    expect(fs.existsSync(path.join(out,j!.id,'.manifest.json'))).toBe(true);
    j!.release();
    expect(fs.existsSync(j!.dir)).toBe(true);
  });

  it('fails closed when another process holds the lock',async()=>{
    const {state,jobs}=await load();
    fs.writeFileSync(path.join(state,'admit.lock'),JSON.stringify({pid:process.pid,at:Date.now(),token:'other'}));
    expect(()=>jobs.admit('s1')).toThrow(/Storage busy/);
    expect(fs.existsSync(path.join(state,'admit.lock'))).toBe(true);
  });

  it('breaks a lock whose owner is dead or stale',async()=>{
    for(const held of [{pid:999999,at:Date.now()},{pid:process.pid,at:Date.now()-60_000}]){
      const {state,jobs}=await load();
      fs.writeFileSync(path.join(state,'admit.lock'),JSON.stringify({...held,token:'other'}));
      const j=jobs.admit('s1');
      expect(j).not.toBeNull();
      j!.release();
      expect(fs.existsSync(path.join(state,'admit.lock'))).toBe(false);
    }
  });

  it('keeps the job count and byte budgets enforced',async()=>{
    const {out,jobs}=await load();
    const future=Date.now()+86_400_000;
    for(let i=0;i<MAX_JOBS;i++)job(out,future);
    expect(()=>jobs.prune()).toThrow(/Storage capacity reached/);
    expect(()=>jobs.admit('s1')).toThrow(/Storage capacity reached/);

    const {out:out2,jobs:jobs2}=await load();
    // 6 x 120 MiB leaves no room for another MAX_JOB_BYTES job in a 768 MiB budget.
    for(let i=0;i<6;i++)job(out2,future,120*1024*1024);
    expect(()=>jobs2.admit('s1')).toThrow(/Storage capacity reached/);
  });

  it('removes expired jobs on demand and leaves fresh ones',async()=>{
    const {out,jobs}=await load();
    const stale=job(out,Date.now()-1000),fresh=job(out,Date.now()+86_400_000);
    jobs.prune();
    expect(fs.existsSync(stale.dir)).toBe(false);
    expect(fs.existsSync(fresh.dir)).toBe(true);
  });

  it('never grants extra quota from corrupt or exhausted state',async()=>{
    const {state,jobs}=await load();
    fs.writeFileSync(path.join(state,'starts.json'),'not json');
    expect(()=>jobs.admit('s1')).toThrow(/Invalid quota state/);
    // the failed attempt must have released the lock, not wedged it
    expect(fs.existsSync(path.join(state,'admit.lock'))).toBe(false);
    expect(()=>jobs.admit('s1')).toThrow(/Invalid quota state/);

    fs.writeFileSync(path.join(state,'starts.json'),'x'.repeat(65536+1));
    expect(()=>jobs.admit('s1')).toThrow(/Invalid quota state/);

    const full=JSON.stringify(Array.from({length:MAX_JOBS},()=>Date.now()));
    fs.writeFileSync(path.join(state,'starts.json'),full);
    expect(jobs.admit('s1')).toBeNull();
    expect(fs.readFileSync(path.join(state,'starts.json'),'utf8')).toBe(full);
  });

  it('caps concurrent admissions at MAX_JOBS',async()=>{
    const {state,jobs}=await load();
    const admitted=[];
    for(let i=0;i<MAX_JOBS*2;i++){
      const j=jobs.admit('s1');
      if(j){admitted.push(j.id);j.release();}
    }
    expect(admitted).toHaveLength(MAX_JOBS);
    expect(JSON.parse(fs.readFileSync(path.join(state,'starts.json'),'utf8'))).toHaveLength(MAX_JOBS);
  });
});

describe('ownedArtifact',()=>{
  it('rejects a job owned by another session',async()=>{
    const {jobs}=await load();
    const j=jobs.admit('s1')!;
    fs.writeFileSync(path.join(j.dir,'tokens.json'),'{}');
    j.publish();
    expect(jobs.ownedArtifact('s1',j.id,'tokens.json')).toBe(path.join(j.dir,'tokens.json'));
    expect(jobs.ownedArtifact('s2',j.id,'tokens.json')).toBeNull();
    expect(jobs.ownedArtifact('s1',j.id,'DESIGN.md')).toBeNull();
    expect(jobs.ownedArtifact('s1','../../etc','tokens.json')).toBeNull();
    j.release();
  });
});
