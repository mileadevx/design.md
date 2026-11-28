import { describe,it,expect,afterEach,beforeEach,vi } from 'vitest';
import * as fs from 'node:fs/promises';
import * as os from 'node:os';
import * as path from 'node:path';
import { execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { serveArtifact } from '../artifacts';

// Simulates the race the read-time cap defends: fstat reports a small file that then reads larger.
const lie = vi.hoisted(()=>({size:null as number|null}));
vi.mock('node:fs',async(orig)=>{
  const actual=await orig<typeof import('node:fs')>();
  return {...actual,fstatSync:(fd:number)=>{
    const s=actual.fstatSync(fd);
    if(lie.size===null)return s;
    return Object.defineProperty(Object.create(Object.getPrototypeOf(s),Object.getOwnPropertyDescriptors(s)),'size',{value:lie.size});
  }};
});

const run=promisify(execFile);
const dirs:string[]=[];
// Callers pass already-resolved paths; on macOS /var is a symlink to /private/var.
const mk=async()=>{const d=await fs.realpath(await fs.mkdtemp(path.join(os.tmpdir(),'dm-art-')));dirs.push(d);return d;};
const status=(res:Response)=>res.status;

beforeEach(()=>{lie.size=null;});
afterEach(async()=>{lie.size=null;await Promise.all(dirs.splice(0).map(d=>fs.rm(d,{recursive:true,force:true})));});

describe('artifact serving',()=>{
 it('serves a file inside the base directory',async()=>{
  const base=await mk(),file=path.join(base,'report.html');
  await fs.writeFile(file,'<p>hi</p>');
  const res=serveArtifact(base,file);
  expect(res.status).toBe(200);
  expect(await res.text()).toBe('<p>hi</p>');
 });
 it('sets the expected security headers',async()=>{
  const base=await mk(),file=path.join(base,'report.html');
  await fs.writeFile(file,'x');
  const h=serveArtifact(base,file).headers;
  expect(h.get('cache-control')).toBe('private, no-store');
  expect(h.get('x-content-type-options')).toBe('nosniff');
  expect(h.get('content-security-policy')).toContain('sandbox');
  expect(h.get('cross-origin-resource-policy')).toBe('same-origin');
  expect(h.get('referrer-policy')).toBe('no-referrer');
  expect(h.get('content-type')).toBe('text/html; charset=utf-8');
 });
 it('rejects .. traversal',async()=>{
  const base=await mk(),outside=await mk();
  await fs.writeFile(path.join(outside,'secret.html'),'secret');
  expect(status(serveArtifact(base,path.join(base,'..',path.basename(outside),'secret.html')))).toBe(404);
 });
 it('rejects an absolute path outside the base directory',async()=>{
  const base=await mk();
  expect(status(serveArtifact(base,'/etc/hosts'))).toBe(404);
 });
 it('rejects a symlink at the final component',async()=>{
  const base=await mk(),outside=await mk(),target=path.join(outside,'secret.html');
  await fs.writeFile(target,'secret');
  const link=path.join(base,'link.html');
  await fs.symlink(target,link);
  expect(status(serveArtifact(base,link))).toBe(404);
 });
 it('rejects a symlink that stays inside the base directory',async()=>{
  const base=await mk(),real=path.join(base,'real.html');
  await fs.writeFile(real,'x');
  const link=path.join(base,'alias.html');
  await fs.symlink(real,link);
  expect(status(serveArtifact(base,link))).toBe(404);
 });
 it('rejects a symlinked ancestor directory pointing outside the base directory',async()=>{
  const base=await mk(),outside=await mk();
  await fs.writeFile(path.join(outside,'secret.html'),'secret');
  await fs.symlink(outside,path.join(base,'sub'));
  expect(status(serveArtifact(base,path.join(base,'sub','secret.html')))).toBe(404);
 });
 it('rejects a hardlink',async()=>{
  const base=await mk(),outside=await mk(),target=path.join(outside,'secret.html');
  await fs.writeFile(target,'secret');
  const linked=path.join(base,'linked.html');
  await fs.link(target,linked);
  expect(status(serveArtifact(base,linked))).toBe(404);
 });
 it('rejects a FIFO',async()=>{
  const base=await mk(),fifo=path.join(base,'pipe.html');
  await run('mkfifo',[fifo]);
  expect((await fs.lstat(fifo)).isFIFO()).toBe(true);
  expect(status(serveArtifact(base,fifo))).toBe(404);
 });
 it('rejects a directory',async()=>{
  const base=await mk(),dir=path.join(base,'dir.html');
  await fs.mkdir(dir);
  expect(status(serveArtifact(base,dir))).toBe(404);
 });
 it('rejects an unsupported extension',async()=>{
  const base=await mk(),file=path.join(base,'run.sh');
  await fs.writeFile(file,'rm -rf /');
  expect(status(serveArtifact(base,file))).toBe(404);
 });
 it('rejects a file larger than the cap',async()=>{
  const base=await mk(),file=path.join(base,'big.png');
  await fs.writeFile(file,Buffer.alloc(25*1024*1024));
  expect(status(serveArtifact(base,file))).toBe(404);
 });
 it('stops reading when the file grows past the cap after the stat',async()=>{
  const base=await mk(),file=path.join(base,'grow.png');
  const chunk=Buffer.alloc(1024*1024,1);
  await fs.writeFile(file,Buffer.concat(Array.from({length:30},()=>chunk)));
  lie.size=1024;
  const res=serveArtifact(base,file);
  expect(res.status).toBe(404);
  expect(res.headers.get('content-length')).toBeNull();
 });
});
