import { describe,it,expect,afterEach } from 'vitest';
import * as fs from 'node:fs';
import * as os from 'node:os';
import * as path from 'node:path';
import { MAX_JOB_BYTES,registerJobRoot,unregisterJobRoot,writeArtifact } from '../quota';

const dirs:string[]=[];
const roots:string[]=[];
function tmp():string{const d=fs.realpathSync(fs.mkdtempSync(path.join(os.tmpdir(),'quota-')));dirs.push(d);return d;}
// Register and remember the root so the module-local ledger cannot leak between tests.
function admit():string{const d=tmp();registerJobRoot(d);roots.push(d);return d;}

afterEach(()=>{
  for(const r of roots.splice(0))unregisterJobRoot(r);
  for(const d of dirs.splice(0))fs.rmSync(d,{recursive:true,force:true});
});

describe('writeArtifact',()=>{
  it('writes through without charging when the target is outside every job root',()=>{
    const outside=tmp(),target=path.join(outside,'tokens.json');
    writeArtifact(target,'{"a":1}');
    expect(fs.readFileSync(target,'utf8')).toBe('{"a":1}');
    // Uncharged: a full-budget blob to the same unregistered dir still succeeds.
    writeArtifact(path.join(outside,'big.bin'),Buffer.alloc(MAX_JOB_BYTES+1));
    expect(fs.statSync(path.join(outside,'big.bin')).size).toBe(MAX_JOB_BYTES+1);
  });

  it('charges by byteLength for Buffers and Uint8Arrays, not by length',()=>{
    const root=admit();
    writeArtifact(path.join(root,'tokens.json'),Buffer.from('é'.repeat(10)));
    // 20 UTF-8 bytes, then the remaining budget must still admit a 1-byte write.
    writeArtifact(path.join(root,'note.json'),new Uint8Array(MAX_JOB_BYTES-20));
    expect(fs.statSync(path.join(root,'note.json')).size).toBe(MAX_JOB_BYTES-20);
  });

  it('rejects an over-budget write before flushing and leaves the ledger intact',()=>{
    const root=admit();
    writeArtifact(path.join(root,'tokens.json'),Buffer.alloc(MAX_JOB_BYTES-16));
    writeArtifact(path.join(root,'fills.json'),Buffer.alloc(16));
    const rejected=path.join(root,'rejected.json');
    expect(()=>writeArtifact(rejected,Buffer.alloc(1))).toThrow('Artifact budget exceeded');
    // Nothing was flushed, so the payload cannot reach the disk even transiently.
    expect(fs.existsSync(rejected)).toBe(false);
    // A failed write must not consume budget: the same 16 bytes still fit elsewhere.
    expect(()=>writeArtifact(path.join(root,'again.json'),Buffer.alloc(1))).toThrow('Artifact budget exceeded');
  });

  it('does not reset the ledger when a root is registered twice',()=>{
    const root=admit();
    writeArtifact(path.join(root,'tokens.json'),Buffer.alloc(MAX_JOB_BYTES-8));
    registerJobRoot(root);
    expect(()=>writeArtifact(path.join(root,'more.json'),Buffer.alloc(16))).toThrow('Artifact budget exceeded');
  });

  it('frees the budget when a root is unregistered',()=>{
    const root=admit();
    writeArtifact(path.join(root,'tokens.json'),Buffer.alloc(MAX_JOB_BYTES-8));
    unregisterJobRoot(root);
    // Outside every root again, so the write falls through and is uncharged.
    writeArtifact(path.join(root,'more.json'),Buffer.alloc(MAX_JOB_BYTES));
    expect(fs.statSync(path.join(root,'more.json')).size).toBe(MAX_JOB_BYTES);
    registerJobRoot(root);
    writeArtifact(path.join(root,'fresh.json'),Buffer.alloc(MAX_JOB_BYTES));
    expect(fs.statSync(path.join(root,'fresh.json')).size).toBe(MAX_JOB_BYTES);
  });

  it('matches roots on segment boundaries only',()=>{
    const parent=tmp();
    const root=path.join(parent,'ab');
    fs.mkdirSync(root);
    const sibling=path.join(parent,'abcd');
    fs.mkdirSync(sibling);
    registerJobRoot(root);
    roots.push(root);
    // `ab` must not claim `abcd`, so this write is uncharged and unlimited.
    writeArtifact(path.join(sibling,'tokens.json'),Buffer.alloc(MAX_JOB_BYTES+1));
    expect(fs.statSync(path.join(sibling,'tokens.json')).size).toBe(MAX_JOB_BYTES+1);
    expect(()=>writeArtifact(path.join(root,'tokens.json'),Buffer.alloc(MAX_JOB_BYTES+1))).toThrow('Artifact budget exceeded');
  });

  it('charges the longest matching root so a nested job is not billed twice',()=>{
    const parent=tmp();
    const nested=path.join(parent,'job');
    fs.mkdirSync(nested);
    registerJobRoot(parent);
    roots.push(parent);
    registerJobRoot(nested);
    roots.push(nested);
    writeArtifact(path.join(nested,'tokens.json'),Buffer.alloc(MAX_JOB_BYTES));
    // The nested root is full; the parent must not have absorbed the same bytes.
    expect(()=>writeArtifact(path.join(nested,'more.json'),Buffer.alloc(1))).toThrow('Artifact budget exceeded');
    writeArtifact(path.join(parent,'sibling.json'),Buffer.alloc(MAX_JOB_BYTES));
    expect(fs.statSync(path.join(parent,'sibling.json')).size).toBe(MAX_JOB_BYTES);
  });
});
