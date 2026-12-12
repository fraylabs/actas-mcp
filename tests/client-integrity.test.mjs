import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtemp,readFile,writeFile,unlink,rmdir} from 'node:fs/promises';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {parseEnv} from 'node:util';
import {Client} from '@modelcontextprotocol/sdk/client/index.js';
import {InMemoryTransport} from '@modelcontextprotocol/sdk/inMemory.js';
import {createAccountsMcp} from '../client/accounts-server.mjs';
import {syncEnv} from '../client/vault.mjs';

test('sync preserves assignments embedded in unselected multiline values',async()=>{
 const dir=await mkdtemp(join(tmpdir(),'sync-')),file=join(dir,'.env.local');
 try{
  for(const force of [true,false])for(const quote of ["'",'"','`']){
   const raw=force?"A=original\nB="+quote+"start\nA=embedded\nend"+quote+"\n":
    'A=\r\nexport B='+quote+'start\r\nA=embedded\r\nend'+quote+'\r\n';
   await writeFile(file,raw);
   await syncEnv(dir,{A:'new'},{force});
   assert.deepEqual({...parseEnv(await readFile(file,'utf8'))},{...parseEnv(raw),A:'new'});
  }
  const malformed="A=original\nB='unterminated\nA=embedded";
  await writeFile(file,malformed);
  await assert.rejects(syncEnv(dir,{A:'new'},{force:true}));
  assert.equal(await readFile(file,'utf8'),malformed);
 }finally{await unlink(file);await rmdir(dir);}
});

test('account connect accepts each credential variant and refuses mixed sets',async()=>{
 const server=createAccountsMcp({invoke:async()=>({accepted:true})});
 const client=new Client({name:'fixture',version:'1'});
 const [local,remote]=InMemoryTransport.createLinkedPair();
 try{
  await server.connect(remote);await client.connect(local);
  const connect=(platform,secretRefs)=>client.callTool({name:'actas_account_connect',arguments:{platform,accountRef:'scout',handle:'scout',email:'scout@example.com',secretRefs}});
  for(const [platform,keys] of Object.entries({github:['token','appId installationId privateKey'],bluesky:['appPassword'],reddit:['clientId clientSecret password'],x:['password'],instagram:['password'],discord:['']})){
   for(const fields of keys){
    const refs=Object.fromEntries(fields.split(' ').filter(Boolean).map(key=>[key,'/fixture/'+key]));
    assert.ok(!(await connect(platform,refs)).isError,platform);
   }
  }
  assert.equal((await connect('github',{token:'/fixture/token',password:'/fixture/password'})).isError,true);
  assert.equal((await connect('github',{appPassword:'/fixture/other'})).isError,true);
  assert.equal((await connect('reddit',{clientId:'/fixture/id'})).isError,true);
 }finally{await client.close();await server.close();}
});
