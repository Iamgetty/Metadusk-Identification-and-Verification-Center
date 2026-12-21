const json = (body, status = 200) => new Response(JSON.stringify(body), {
  status, headers: { "content-type":"application/json; charset=utf-8", "cache-control":"no-store", "x-content-type-options":"nosniff" },
});
const DII_ORIGIN = "http://metadusk-dii-backend.internal";
const MTS_ORIGIN = "http://metadusk-mts-backend.internal";
const MTS_PREFIX = "/mts";
const DII_STATE_AUTHORITY_PREFIX = "/internal/dii-state-authority";
const DII_STATE_AUTHORITY_ORIGIN = "http://metadusk-dii-state-authority.internal";
const HOP = Object.freeze(["connection","keep-alive","proxy-authenticate","proxy-authorization","proxy-connection","te","trailer","transfer-encoding","upgrade"]);
function stripHop(headers) {
  const nominated=(headers.get("connection")??"").split(",").map(v=>v.trim().toLowerCase()).filter(Boolean);
  for(const n of HOP)headers.delete(n);
  for(const n of nominated)if(/^[!#$%&'*+.^_`|~0-9a-z-]+$/.test(n))headers.delete(n);
}
function backendRequest(request, origin, prefix="") {
  const incoming=new URL(request.url), target=new URL(origin);
  target.pathname=prefix?(incoming.pathname.slice(prefix.length)||"/"):incoming.pathname;
  target.search=incoming.search;
  const headers=new Headers(request.headers);stripHop(headers);headers.delete("host");headers.delete("forwarded");
  // The shared hostname can carry DII browser cookies. MTS is bearer/API-only;
  // never forward DII session cookies across the service boundary.
  if(prefix === MTS_PREFIX || prefix === DII_STATE_AUTHORITY_PREFIX) headers.delete("cookie");
  for(const n of [...headers.keys()])if(n.startsWith("x-forwarded-")||n==="x-real-ip")headers.delete(n);
  headers.set("x-forwarded-host",incoming.host);headers.set("x-forwarded-proto",incoming.protocol.slice(0,-1));headers.set("cache-control","no-store");
  return new Request(target,{method:request.method,headers,body:["GET","HEAD"].includes(request.method)?undefined:request.body,redirect:"manual",duplex:"half"});
}
function backendResponse(response,publicOrigin,prefix="",privateOrigin=DII_ORIGIN) {
  const headers=new Headers(response.headers);stripHop(headers);headers.set("cache-control","no-store");headers.set("x-content-type-options","nosniff");
  // MTS is stateless and bearer-only; do not let it set host-scoped browser cookies.
  if(prefix === MTS_PREFIX || prefix === DII_STATE_AUTHORITY_PREFIX) headers.delete("set-cookie");
  const location=headers.get("location");
  if(location){try{const redirect=new URL(location,privateOrigin);if(redirect.origin===privateOrigin){const publicUrl=new URL(publicOrigin);publicUrl.pathname=prefix+redirect.pathname;publicUrl.search=redirect.search;publicUrl.hash=redirect.hash;headers.set("location",publicUrl.toString());}}catch{headers.delete("location");}}
  return new Response(response.body,{status:response.status,statusText:response.statusText,headers});
}
function binding(env,name){const value=env?.[name];return value&&typeof value.fetch==="function"?value:null;}
async function probe(service,request,env,name,origin,prefix=""){
  const backend=binding(env,name);if(!backend)return false;
  const probeRequest=prefix?new Request(new URL(prefix+"/health/ready",request.url),{method:"GET",headers:request.headers}):request;
  try{return (await backend.fetch(backendRequest(probeRequest,origin,prefix))).ok;}catch{return false;}
}
export default {
 async fetch(request,env){
  const url=new URL(request.url);
  // Reject encoded path separators and NUL before routing so intermediaries and
  // backend frameworks cannot disagree about the DII/MTS route boundary.
  if (/%(?:2f|5c|00)/i.test(url.pathname)) return json({ error: "invalid_path" }, 400);
  // Internal DII service calls use the same shared hostname but a dedicated
  // Worker service binding. The authority enforces its own bearer-token check;
  // browser cookies are never forwarded to this boundary.
  if(url.pathname===DII_STATE_AUTHORITY_PREFIX||url.pathname.startsWith(DII_STATE_AUTHORITY_PREFIX+"/")){
    const signerQualificationPath = url.pathname === DII_STATE_AUTHORITY_PREFIX + "/internal/qualification/signer";
    if((request.method!=="POST" && !(signerQualificationPath && request.method==="GET"))||url.search)return json({error:"not_found"},404);
    const authority=binding(env,"DII_STATE_AUTHORITY");
    if(!authority)return json({service:"metadusk-identity-edge",status:"not_ready",reason:"dii_state_authority_binding_missing"},503);
    try{
      const response=await authority.fetch(backendRequest(request,DII_STATE_AUTHORITY_ORIGIN,DII_STATE_AUTHORITY_PREFIX));
      return backendResponse(response,url.origin,DII_STATE_AUTHORITY_PREFIX,DII_STATE_AUTHORITY_ORIGIN);
    }catch{
      return json({error:"dii_state_authority_unavailable",message:"Metadusk Identity is temporarily unavailable."},503);
    }
  }
  if(request.method==="GET"&&url.pathname==="/health/live")return json({service:"metadusk-identity-edge",status:"alive"});
  if(request.method==="GET"&&url.pathname==="/health/edge")return json({service:"metadusk-identity-edge",status:"alive",backends:["dii","mts"]});
  if(request.method==="GET"&&url.pathname==="/health/ready"){
    const checks=await Promise.all([
      probe("dii",request,env,"DII_BACKEND",DII_ORIGIN),
      probe("mts",request,env,"MTS_BACKEND",MTS_ORIGIN,"/mts"),
    ]);
    const ready=checks.every(Boolean);
    return json({service:"metadusk-identity-edge",status:ready?"ready":"not_ready",backends:{dii:checks[0]?"ready":"unavailable",mts:checks[1]?"ready":"unavailable"}},ready?200:503);
  }
  const isMts=url.pathname===MTS_PREFIX||url.pathname.startsWith(MTS_PREFIX+"/");
  const backend=binding(env,isMts?"MTS_BACKEND":"DII_BACKEND");
  if(!backend)return json({service:"metadusk-identity-edge",status:"not_ready",reason:isMts?"mts_backend_binding_missing":"dii_backend_binding_missing"},503);
  const origin=isMts?MTS_ORIGIN:DII_ORIGIN;
  try{
    const response=await backend.fetch(backendRequest(request,origin,isMts?MTS_PREFIX:""));
    return backendResponse(response,url.origin,isMts?MTS_PREFIX:"",origin);
  }catch{
    return json({error:isMts?"mts_backend_unavailable":"dii_backend_unavailable",message:"Metadusk Identity is temporarily unavailable."},503);
  }
 },
};
