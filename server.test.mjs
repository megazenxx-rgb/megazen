import {test} from 'node:test'
import assert from 'node:assert/strict'
import {generateKeyPair,SignJWT} from 'jose'
import {randomUUID} from 'node:crypto'
import {service} from './server.mjs'
import {Client} from '@modelcontextprotocol/sdk/client/index.js'
import {StreamableHTTPClientTransport} from '@modelcontextprotocol/sdk/client/streamableHttp.js'

test('OAuth sınırı ve iki MCP okuması',async t=>{
  const env=Object.fromEntries(['FS_KEY','FS_SECRET','FS_TOKEN','FS_TOKEN_SECRET','OWNER_SUB','CLIENT_ID'].map(k=>[k,randomUUID()]))
  Object.assign(env,{RENDER_EXTERNAL_HOSTNAME:'service.invalid',AUTH0_DOMAIN:'auth.invalid'})
  const {privateKey,publicKey}=await generateKeyPair('RS256')
  const sign=changes=>new SignJWT({iss:'https://auth.invalid/',aud:'https://service.invalid/mcp',sub:env.OWNER_SUB,azp:env.CLIENT_ID,scope:'diary:read',exp:Math.floor(Date.now()/1000)+60,...changes}).setProtectedHeader({alg:'RS256'}).sign(privateKey)
  let calls=0
  const app=service(env,async(url,opts)=>{
    calls++
    assert.match(opts.headers.Authorization,/oauth_signature="/)
    assert.equal(url,'https://platform.fatsecret.com/rest/'+(calls===1?'food-entries':'weight/month')+'/v1?format=json&date=1')
    const row={date_int:1,weight_comment:'omit',weight_kg:70,protein:5}
    return Response.json(calls===1?{food_entries:{food_entry:row}}:{month:{day:[row]}})
  },publicKey)
  const http=app.listen(0,'127.0.0.1')
  t.after(()=>http.close())
  await new Promise(resolve=>http.once('listening',resolve))
  const url=new URL('http://127.0.0.1:'+http.address().port+'/mcp')
  assert.equal((await fetch(url)).status,401)
  for(const changes of [{sub:'other'},{azp:'other'},{scope:''},{exp:1},{aud:'other'}]){
    assert.equal((await fetch(url,{headers:{Authorization:'Bearer '+await sign(changes)}})).status,changes.exp||changes.aud?401:403)
  }
  const client=new Client({name:'test',version:'1'})
  await client.connect(new StreamableHTTPClientTransport(url,{requestInit:{headers:{Authorization:'Bearer '+await sign({})}}}))
  const names=(await client.listTools()).tools.map(x=>x.name)
  assert.deepEqual(names,['food_diary','weight_month'])
  const date='1970-01-02'
  for(const name of names){
    const r=await client.callTool({name,arguments:{date}})
    assert.deepEqual(JSON.parse(r.content[0].text),[name===names[0]?{date,protein:5}:{date,weight_kg:70}])
  }
  assert.equal((await client.callTool({name:names[0],arguments:{date:'2025-02-30'}})).isError,true)
  assert.equal(calls,2)
  await client.close()
})
