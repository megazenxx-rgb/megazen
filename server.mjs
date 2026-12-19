import express from 'express'
import {createHmac,randomBytes} from 'node:crypto'
import OAuth from 'oauth-1.0a'
import {createRemoteJWKSet,jwtVerify} from 'jose'
import {McpServer} from '@modelcontextprotocol/sdk/server/mcp.js'
import {StreamableHTTPServerTransport} from '@modelcontextprotocol/sdk/server/streamableHttp.js'
import {z} from 'zod'

export function service(env,request=fetch,keys){
  const get=k=>{if(!env[k]?.trim()) throw Error('Eksik ayar '+k); return env[k].trim()}
  const base='https://'+get('RENDER_EXTERNAL_HOSTNAME')
  const resource=base+'/mcp'
  const issuer='https://'+get('AUTH0_DOMAIN')+'/'
  const owner=get('OWNER_SUB'), client=get('CLIENT_ID')
  keys??=createRemoteJWKSet(new URL('.well-known/jwks.json',issuer))
  const signer=new OAuth({
    consumer:{key:get('FS_KEY'),secret:get('FS_SECRET')},
    signature_method:'HMAC-SHA1',
    hash_function:(data,key)=>createHmac('sha1',key).update(data).digest('base64')
  })
  signer.getNonce=()=>randomBytes(24).toString('hex')
  const token={key:get('FS_TOKEN'),secret:get('FS_TOKEN_SECRET')}
  async function read(weight,date){
    const url='https://platform.fatsecret.com/rest/'+(weight?'weight/month':'food-entries')+'/v1'
    const data={format:'json',date:String(Date.parse(date)/86400000)}
    const headers=signer.toHeader(signer.authorize({url,method:'GET',data:{...data}},token))
    const response=await request(url+'?'+new URLSearchParams(data),{headers,redirect:'error',signal:AbortSignal.timeout(10000)})
    if(!response.ok) throw Error()
    const body=await response.json()
    const group=weight?'month':'food_entries'
    if(body.error || !(group in body)) throw Error()
    const rows=body[group]?.[weight?'day':'food_entry']??[]
    const fields=weight?['weight_kg']:['meal','food_entry_name','food_entry_description','calories','protein','carbohydrate','fat']
    return [rows].flat().map(row=>{
      const day=new Date(Number(row.date_int)*86400000).toISOString().slice(0,10)
      if(weight?day.slice(0,7)!==date.slice(0,7):day!==date) throw Error()
      return {date:day,...Object.fromEntries(fields.filter(k=>['string','number'].includes(typeof row[k])).map(k=>[k,row[k]]))}
    })
  }
  const app=express()
  app.disable('x-powered-by')
  app.use((req,res,next)=>{
    res.set('Cache-Control','no-store')
    if(req.headers.origin && ![base,'https://chatgpt.com'].includes(req.headers.origin)) return res.sendStatus(403)
    next()
  })
  const metadata='/.well-known/oauth-protected-resource/mcp'
  app.get([metadata,'/.well-known/oauth-protected-resource'],(_,res)=>res.json({
    resource,authorization_servers:[issuer],scopes_supported:['diary:read'],bearer_methods_supported:['header']
  }))
  app.all('/mcp',async(req,res,next)=>{
    try{
      const jwt=/^Bearer ([^ ]+)$/i.exec(req.headers.authorization)?.[1]
      if(!jwt) throw Error()
      const {payload}=await jwtVerify(jwt,keys,{issuer,audience:resource,algorithms:['RS256'],requiredClaims:['exp']})
      if(payload.sub!==owner || payload.azp!==client || !payload.scope?.split(' ').includes('diary:read')) return res.sendStatus(403)
    }catch{
      return res.set('WWW-Authenticate','Bearer resource_metadata="'+base+metadata+'", scope="diary:read"').sendStatus(401)
    }
    if(req.method!=='POST') return res.set('Allow','POST').sendStatus(405)
    next()
  })
  app.post('/mcp',express.json({limit:'16kb'}),async(req,res)=>{
    const server=new McpServer({name:'fatsecret-personal',version:'1.0.0'})
    for(const weight of [false,true]){
      server.registerTool(weight?'weight_month':'food_diary',{
        description:weight?'Verilen tarihin ayındaki kilo kayıtları (kg)':'Günlük öğünler, kcal ve makrolar (g)',
        inputSchema:z.strictObject({date:z.iso.date().refine(s=>s>='1970-01-01').describe('YYYY-MM-DD')}),
        annotations:{readOnlyHint:true,destructiveHint:false,idempotentHint:true,openWorldHint:true}
      },async({date})=>{
        try{return {content:[{type:'text',text:JSON.stringify(await read(weight,date))}]}}
        catch{return {isError:true,content:[{type:'text',text:'FatSecret verisi alınamadı.'}]}}
      })
    }
    const transport=new StreamableHTTPServerTransport({sessionIdGenerator:undefined,enableJsonResponse:true})
    res.on('close',()=>server.close().catch(()=>{}))
    await server.connect(transport)
    await transport.handleRequest(req,res,req.body)
  })
  app.use((err,req,res,next)=>{if(!res.headersSent)res.sendStatus(400);else res.end()})
  return app
}
if(import.meta.main) service(process.env).listen(Number(process.env.PORT||10000))
