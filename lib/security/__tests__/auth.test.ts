import { describe,it,expect,beforeEach,afterEach } from 'vitest';
import { createHmac } from 'node:crypto';
import { authorized,newSession,validSession,requestOwner,authRateLimit,resetAuthRateLimit,SESSION_COOKIE,AUTH_RATE_LIMIT } from '../auth';

const KEY='k'.repeat(32);
const req=(cookie?:string,headers:Record<string,string>={})=>new Request('https://app.test/api/output/x',{headers:cookie?{cookie,...headers}:headers});
const sign=(payload:string)=>createHmac('sha256',KEY).update(payload).digest('hex');
const forge=(id:string,iat:number,exp:number)=>{const p=`${id}.${iat}.${exp}`;return p+'.'+sign(p);};

beforeEach(()=>{process.env.DESIGNMD_ACCESS_TOKEN=KEY;resetAuthRateLimit();});
afterEach(()=>{delete process.env.DESIGNMD_ACCESS_TOKEN;resetAuthRateLimit();});

describe('session tokens',()=>{
 it('verifies a freshly minted session',()=>expect(validSession(newSession())).toMatch(/^[a-f0-9]{64}$/));
 it('mints distinct ids',()=>{const a=newSession(),b=newSession();expect(a.split('.')[0]).not.toBe(b.split('.')[0]);expect(validSession(a)).not.toBe(validSession(b));});
 it('rejects an expired session that carries a correct signature',()=>{
  const id='a'.repeat(64),now=Math.floor(Date.now()/1000);
  expect(validSession(forge(id,now-7200,now-3600))).toBeNull();
 });
 it('accepts a session that expires in the future',()=>{
  const id='b'.repeat(64),now=Math.floor(Date.now()/1000);
  expect(validSession(forge(id,now,now+60))).toBe(id);
 });
 it('rejects tampered iat/exp with an unchanged signature',()=>{
  const [id,iat,exp,sig]=newSession().split('.');
  expect(validSession(`${id}.${iat}.${Number(exp)+86400}.${sig}`)).toBeNull();
  expect(validSession(`${id}.${Number(iat)-1}.${exp}.${sig}`)).toBeNull();
 });
 it('rejects truncated, garbage and missing values',()=>{
  const [id,iat,exp]=newSession().split('.');
  for(const bad of [undefined,'',`${id}.${iat}.${exp}`,`${id}.${iat}.${exp}.${'z'.repeat(64)}`,'....','nope',null])expect(validSession(bad??undefined)).toBeNull();
 });
});

describe('cookie parsing',()=>{
 it('reads the owner from a well-formed cookie',()=>{
  const token=newSession(),id=token.split('.')[0];
  expect(requestOwner(req(`${SESSION_COOKIE}=${token}`))).toBe(id);
 });
 it('tolerates surrounding cookies and whitespace',()=>{
  const token=newSession();
  expect(requestOwner(req(`a=1; ${SESSION_COOKIE}=${token} ; b=2`))).toBe(token.split('.')[0]);
 });
 it('rejects duplicate cookie names',()=>{
  const token=newSession();
  expect(requestOwner(req(`${SESSION_COOKIE}=${token}; ${SESSION_COOKIE}=${token}`))).toBeNull();
 });
 it('ignores empty names and returns null when absent',()=>{
  const token=newSession();
  expect(requestOwner(req(`=x; ${SESSION_COOKIE}=${token}`))).toBe(token.split('.')[0]);
  expect(requestOwner(req('other=1'))).toBeNull();
  expect(requestOwner(req())).toBeNull();
 });
 it('keeps values containing = intact',()=>{
  const token=newSession()+'=',id=token.split('.')[0];
  expect(requestOwner(req(`${SESSION_COOKIE}=${token}`))).toBeNull();
  expect(requestOwner(req(`${SESSION_COOKIE}=${id}`))).toBeNull();
 });
});

describe('basic auth',()=>{
 const basic=(value:string)=>new Request('https://app.test/',{headers:{authorization:'Basic '+Buffer.from(value).toString('base64')}});
 it('accepts the configured key',()=>expect(authorized(basic(`designmd:${KEY}`))).toBe(true));
 it('rejects a wrong key',()=>expect(authorized(basic(`designmd:${'k'.repeat(31)}x`))).toBe(false));
 it('rejects an absent header',()=>expect(authorized(new Request('https://app.test/'))).toBe(false));
 it('rejects a too-short configured key',()=>{process.env.DESIGNMD_ACCESS_TOKEN='short';expect(authorized(basic('designmd:short'))).toBe(false);});
 it('rejects when unconfigured',()=>{delete process.env.DESIGNMD_ACCESS_TOKEN;expect(authorized(basic(`designmd:${KEY}`))).toBe(false);});
});

describe('auth rate limit',()=>{
 const from=(ip:string)=>req(undefined,{'x-forwarded-for':ip});
 it('blocks after the cap and reports a retry hint',()=>{
  for(let i=0;i<AUTH_RATE_LIMIT;i++)expect(authRateLimit(from('203.0.113.7')).ok).toBe(true);
  const blocked=authRateLimit(from('203.0.113.7'));
  expect(blocked.ok).toBe(false);
  expect(blocked.retryAfter).toBeGreaterThan(0);
 });
 it('keeps separate identities in separate windows',()=>{
  for(let i=0;i<AUTH_RATE_LIMIT;i++)authRateLimit(from('203.0.113.8'));
  expect(authRateLimit(from('203.0.113.8')).ok).toBe(false);
  expect(authRateLimit(from('203.0.113.9')).ok).toBe(true);
 });
 it('fails closed once the key table is saturated',()=>{
  for(let i=0;i<1024;i++)authRateLimit(from(`198.51.100.${i}`));
  const fresh=authRateLimit(from('192.0.2.1'));
  expect(fresh.ok).toBe(false);
  expect(fresh.retryAfter).toBeGreaterThan(0);
 });
});
