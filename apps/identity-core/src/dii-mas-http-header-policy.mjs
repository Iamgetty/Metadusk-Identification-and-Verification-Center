const SENSITIVE_HEADERS=new Set(['host','content-type','content-digest','signature','signature-input','content-length','transfer-encoding','authorization','forwarded','x-forwarded-host','x-forwarded-proto','x-forwarded-port','x-forwarded-for']);
const HEADER_NAME=/^[!#$%&'*+.^_`|~0-9A-Za-z-]+$/;
function reject(){const error=new Error('The authenticated service request is invalid.');error.code='DII_SERVICE_AUTH_REQUIRED';error.status=401;return error}
export function assertNoDuplicateDiiMasSecurityHeaders(rawHeaders){
 if(!Array.isArray(rawHeaders)||rawHeaders.length%2!==0)throw reject();
 const seen=new Set();
 for(let index=0;index<rawHeaders.length;index+=2){
  const name=rawHeaders[index];
  if(typeof name!=='string'||!HEADER_NAME.test(name))throw reject();
  const normalized=name.toLowerCase();
  if(SENSITIVE_HEADERS.has(normalized)){
   if(seen.has(normalized))throw reject();
   seen.add(normalized);
  }
 }
 if(seen.has('content-length')&&seen.has('transfer-encoding'))throw reject();
 return true;
}
