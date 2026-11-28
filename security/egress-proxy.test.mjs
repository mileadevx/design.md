import test from 'node:test';
import assert from 'node:assert/strict';
import net from 'node:net';
import { publicAddress, resolvePublic, parseAuthority, parseBindAddress, parsePort, parseDenyCidrs } from './egress-proxy.mjs';
test('denies private and special addresses',()=>{
 for(const ip of ['127.0.0.1','10.0.0.1','169.254.169.254','100.64.0.1','192.168.0.1','::1','::ffff:127.0.0.1','fc00::1','fe80::1','2001:db8::1'])assert.equal(publicAddress(ip),false,ip);
 assert.equal(publicAddress('1.1.1.1'),true);
 assert.equal(publicAddress('2606:4700:4700::1111'),true);
});
test('mixed DNS answers fail closed',async()=>{
 await assert.rejects(resolvePublic('example.com',async()=>[{address:'1.1.1.1',family:4},{address:'10.0.0.1',family:4}]));
});
test('CONNECT only permits HTTPS port',()=>{
 assert.equal(parseAuthority('example.com:443'),'example.com');
 for(const value of ['localhost:443','foo.internal:443','example.com:80','user@example.com:443'])assert.throws(()=>parseAuthority(value));
});
test('bind address defaults to loopback and rejects hostnames',()=>{
 assert.equal(parseBindAddress(undefined),'127.0.0.1');
 assert.equal(parseBindAddress('  '),'127.0.0.1');
 assert.equal(parseBindAddress('0.0.0.0'),'0.0.0.0');
 assert.equal(parseBindAddress('::'),'::');
 assert.equal(parseBindAddress('::1'),'::1');
 for(const value of ['localhost','egress','example.com','0.0.0.0:8081','','*']) {
  if(value==='')continue;
  assert.throws(()=>parseBindAddress(value),`bind ${value}`);
 }
});
test('port parsing is strict and bounded',()=>{
 assert.equal(parsePort(undefined),8081);
 assert.equal(parsePort('9090'),9090);
 for(const value of ['0','65536','-1','80.5','http','1e4'])assert.throws(()=>parsePort(value),`port ${value}`);
});
test('deny CIDR parsing registers by CIDR family and fails closed',()=>{
 const list=new net.BlockList();
 assert.equal(parseDenyCidrs('172.31.240.0/24,2001:db8:beef::/48',list),list);
 assert.equal(list.check('::ffff:172.31.240.2','ipv6'),true,'mapped form of a v4 deny must still match');
 assert.equal(list.check('2001:db8:beef::1','ipv6'),true);
 assert.equal(list.check('172.31.241.1','ipv4'),false);
 for(const value of ['172.31.240.0','not-an-ip/24','172.31.240.0/33','::1/129','1.1.1.1/']) {
  assert.throws(()=>parseDenyCidrs(value,new net.BlockList()),`cidr ${value}`);
 }
});
test('mixed DNS answers fail closed on family mismatch',async()=>{
 await assert.rejects(resolvePublic('example.com',async()=>[{address:'1.1.1.1',family:6}]));
 await assert.rejects(resolvePublic('example.com',async()=>[]));
});
test('literal IP hosts skip the resolver',async()=>{
 let called=false;
 const answer=await resolvePublic('1.1.1.1',async()=>{called=true;return[];});
 assert.equal(called,false);
 assert.deepEqual(answer,{address:'1.1.1.1',family:4});
 await assert.rejects(resolvePublic('127.0.0.1',async()=>{called=true;return[];}));
});
test('authority parsing rejects traversal and trailing-dot escapes',()=>{
 assert.equal(parseAuthority('example.com:443'),'example.com');
 assert.equal(parseAuthority('EXAMPLE.com:443'),'example.com');
 assert.equal(parseAuthority('[2606:4700:4700::1111]:443'),'2606:4700:4700::1111');
 // A trailing dot is an absolute FQDN; it is stripped before the suffix check,
 // so it cannot be used to smuggle '.internal' past the deny list.
 assert.equal(parseAuthority('example.com.:443'),'example.com');
 for(const value of ['a.localhost:443','x.y.internal:443','example.com:4437','example.com',''])assert.throws(()=>parseAuthority(value),`authority ${value}`);
});
