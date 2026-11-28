import { describe,it,expect,vi,afterEach } from 'vitest';
import { parseExtraction, readSmallJson } from '../input';

const jsonReq=(body:ReadableStream<Uint8Array>|string)=>new Request('https://app.test/api/extract',{
  method:'POST',
  headers:{'content-type':'application/json'},
  body,
  duplex:'half',
} as RequestInit);

afterEach(()=>vi.unstubAllEnvs());

describe('extraction admission',()=>{
 it('accepts a normal URL',()=>expect(parseExtraction({url:'example.com'}).url).toBe('https://example.com/'));
 it('rejects unsafe options',()=>{
  for(const input of [{url:'http://example.com'},{url:'https://a:b@example.com'},{url:'https://example.com/?token=x'},{url:'example.com',maxPages:100},{url:'example.com',noInteraction:false},{url:'example.com',unknown:true}])expect(()=>parseExtraction(input)).toThrow();
 });
});

describe('request body admission',()=>{
 it('parses a well-formed JSON body',async()=>{
  await expect(readSmallJson(jsonReq('{"url":"example.com"}'))).resolves.toEqual({url:'example.com'});
 });

 it('rejects a non-JSON content type before reading',async()=>{
  const req=new Request('https://app.test/api/extract',{method:'POST',headers:{'content-type':'text/plain'},body:'{}'});
  await expect(readSmallJson(req)).rejects.toThrow(/JSON required/);
 });

 it('rejects a body over the byte cap',async()=>{
  await expect(readSmallJson(jsonReq(JSON.stringify({url:'a'.repeat(9000)})))).rejects.toThrow(/too large/);
 });

 // Slowloris: the extraction deadline starts only after this resolves, so an
 // unbounded read would pin a request slot indefinitely.
 it('aborts a body that never finishes',async()=>{
  vi.stubEnv('DESIGNMD_BODY_READ_DEADLINE_MS','50');
  const stalled=new ReadableStream<Uint8Array>({
    start(c){c.enqueue(new TextEncoder().encode('{"url":'));},
    // Never closes or enqueues again.
  });
  const started=Date.now();
  await expect(readSmallJson(jsonReq(stalled))).rejects.toThrow(/timeout/);
  expect(Date.now()-started).toBeLessThan(2000);
 });

 it('keeps the default deadline when the override is malformed',async()=>{
  for(const bad of ['0','-1','abc','1e4','']){
    vi.stubEnv('DESIGNMD_BODY_READ_DEADLINE_MS',bad);
    await expect(readSmallJson(jsonReq('{"url":"example.com"}'))).resolves.toEqual({url:'example.com'});
  }
 });
});
