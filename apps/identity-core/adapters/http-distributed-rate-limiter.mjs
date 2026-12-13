function createConfig(env) {
  let endpoint;
  try { endpoint = new URL(env.IDENTITY_DISTRIBUTED_RATE_LIMITER_URL ?? ''); }
  catch { throw new TypeError('IDENTITY_DISTRIBUTED_RATE_LIMITER_URL must be a valid HTTPS URL.'); }
  if (endpoint.protocol !== 'https:' || endpoint.username || endpoint.password || endpoint.search || endpoint.hash) {
    throw new TypeError('Distributed rate limiter endpoint must use HTTPS without credentials, query or fragment.');
  }
  const token=env.IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN;
  if(typeof token!=='string' || token.length<32 || token.length>4096) {
    throw new TypeError('IDENTITY_DISTRIBUTED_RATE_LIMITER_TOKEN must be supplied by the secret manager.');
  }
  return {endpoint,token};
}
export function createAccountSecurityRateLimiter({env=process.env,fetchImpl=globalThis.fetch}={}) {
  const {endpoint,token}=createConfig(env);
  const call=async(payload)=>{
    let response;
    try {
      response=await fetchImpl(endpoint,{method:'POST',headers:{authorization:'Bearer '+token,'content-type':'application/json',accept:'application/json','cache-control':'no-store'},body:JSON.stringify(payload),redirect:'error',signal:AbortSignal.timeout(3000)});
    } catch { throw new Error('Distributed account-security rate limiter is unavailable.'); }
    if(!response.ok){await response.body?.cancel().catch(()=>undefined);throw new Error('Distributed account-security rate limiter rejected the request.');}
    const length=response.headers.get('content-length');
    if(length && (!/^\d+$/.test(length)||Number(length)>4096)){await response.body?.cancel().catch(()=>undefined);throw new Error('Distributed rate limiter response is invalid.');}
    let body;
    try { body=await response.json(); } catch { throw new Error('Distributed rate limiter response is invalid.'); }
    if(!body || typeof body.allowed!=='boolean') throw new Error('Distributed rate limiter response is invalid.');
    return body.allowed;
  };
  const limiter=async(input)=>call({operation:'check',input});
  limiter.healthCheck=async()=>{try{return (await call({operation:'health'}))===true;}catch{return false;}};
  return limiter;
}
export default createAccountSecurityRateLimiter;
