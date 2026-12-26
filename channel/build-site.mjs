import {createHash,createPublicKey,verify} from 'node:crypto';
import {readFile,mkdir,writeFile,lstat,readdir} from 'node:fs/promises';
import {resolve,dirname,join} from 'node:path';
import {fileURLToPath} from 'node:url';
const ROOT=dirname(fileURLToPath(import.meta.url));
export const REPO='jurijbakh-source/BEM-Messenger-Beta';
export const BASE='https://jurijbakh-source.github.io/BEM-Messenger-Beta/';
export const LANDING='e12089458125dc49c9c033f2c85a9c7801ef8699a77bbd9cf166f4fdea8164fc';
const PIN='MCowBQYDK2VwAyEAUCrufQtp2kF1Ee233Dvh7LzyWuKLAN3INa3oapFkPEQ=';
const ROLES=['androidManifest','androidSignature','androidPayload','windowsManifest','windowsSignature','windowsPayload'];
const ANDROID=['versionName','versionCode','packageName','apkSha256','apkUrl','channel'];
const WINDOWS=['schemaVersion','platform','productId','channel','versionName','buildNumber','architecture','bundleUrl','bundleSha256','bundleSize'];
const SHA=/^[a-f0-9]{64}$/;
function demand(ok){if(!ok)throw Error('Channel policy refused');}
export const hash=b=>createHash('sha256').update(b).digest('hex');
function exact(o,keys){demand(o&&typeof o==='object'&&!Array.isArray(o)&&Object.keys(o).length===keys.length&&keys.every(k=>Object.hasOwn(o,k)));}
function integer(x,min,max){demand(Number.isSafeInteger(x)&&x>=min&&x<=max);}
function parse(bytes){demand(bytes.length>0&&bytes.length<=65536);const value=JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));demand(Buffer.from(JSON.stringify(value)).equals(bytes));return value;}
export function policy(bytes,expected,tag){
 demand(SHA.test(expected)&&hash(bytes)===expected);
 const p=parse(bytes);
 exact(p,['schemaVersion','firstRelease','repository','tag','releaseId','commit','versionName','buildNumber','androidSignerSha256','releaseGateReviewSha256','assets']);
 demand(p.schemaVersion===1&&p.firstRelease===true&&p.repository===REPO&&p.tag===tag&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,79}$/.test(tag));
 integer(p.releaseId,1,Number.MAX_SAFE_INTEGER);demand(/^[a-f0-9]{40}$/.test(p.commit));
 demand(typeof p.versionName==='string'&&/^[0-9]+(?:\.[0-9]+){1,3}$/.test(p.versionName));
 integer(p.buildNumber,1,2100000000);demand(p.androidSignerSha256==='732b50229cd23849f3384c5f5c85b77459e7a6c0c8feae57d0c1ff0a2bef281d'&&SHA.test(p.releaseGateReviewSha256));
 exact(p.assets,ROLES);const ids=new Set(),names=new Set();
 for(const role of ROLES){
  const a=p.assets[role];exact(a,['id','name','size','sha256']);
  integer(a.id,1,Number.MAX_SAFE_INTEGER);integer(a.size,1,role.endsWith('Manifest')?16384:role.endsWith('Signature')?88:512*1024*1024);
  demand(SHA.test(a.sha256)&&typeof a.name==='string'&&/^[A-Za-z0-9][A-Za-z0-9._-]{0,119}$/.test(a.name)&&!ids.has(a.id)&&!names.has(a.name));
  ids.add(a.id);names.add(a.name);
  demand(a.name.endsWith(role.endsWith('Manifest')?'.json':role.endsWith('Signature')?'.json.sig':role==='androidPayload'?'.apk':'.zip'));
 }
 demand(ROLES.reduce((s,r)=>s+p.assets[r].size,0)+1237<1000000000);
 return p;
}
export function sitePath(p,role){return role==='androidManifest'?'updates/manifest.json':role==='androidSignature'?'updates/manifest.json.sig':role==='windowsManifest'?'updates/windows/manifest.json':role==='windowsSignature'?'updates/windows/manifest.json.sig':`releases/${p.tag}/${p.assets[role].name}`;}
function types(role){return role.endsWith('Manifest')?['application/json']:role.endsWith('Signature')?['text/plain','application/octet-stream','application/pgp-signature']:role==='androidPayload'?['application/vnd.android.package-archive','application/octet-stream']:['application/zip','application/octet-stream'];}
export function manifests(p,data,keyPem){
 const key=createPublicKey(keyPem);demand(key.asymmetricKeyType==='ed25519'&&key.export({format:'der',type:'spki'}).toString('base64')===PIN);
 for(const platform of ['android','windows']){
  const bytes=data[platform+'Manifest'],side=data[platform+'Signature'];
  const v=parse(bytes),fields=platform==='android'?ANDROID:WINDOWS;exact(v,fields);
  demand(Buffer.from(JSON.stringify(Object.fromEntries(fields.map(k=>[k,v[k]])))).equals(bytes));
  demand(side.length===88&&side.equals(Buffer.from(side.toString('ascii'),'ascii'))&&/^[A-Za-z0-9+/]{86}==$/.test(side.toString('ascii')));
  const sig=Buffer.from(side.toString('ascii'),'base64');demand(sig.length===64&&Buffer.from(sig.toString('base64'),'ascii').equals(side)&&verify(null,bytes,key,sig));
  demand(v.channel==='beta'&&v.versionName===p.versionName);
  const a=p.assets[platform+'Payload'],url=BASE+sitePath(p,platform+'Payload');
  if(platform==='android')demand(v.packageName==='com.example.bem_messenger'&&v.versionCode===p.buildNumber&&v.apkSha256===a.sha256&&v.apkUrl===url);
  else demand(v.schemaVersion===1&&v.platform==='windows'&&v.productId==='com.example.bem_messenger'&&v.buildNumber===p.buildNumber&&v.architecture==='x64'&&v.bundleSha256===a.sha256&&v.bundleSize===a.size&&v.bundleUrl===url);
 }
}
async function body(url,limit,accepted,{releaseAsset=false,api=false}={}){
 let next=url;
 for(let hops=0;hops<3;hops++){
  const u=new URL(next);demand(u.protocol==='https:'&&!u.username&&!u.password&&!u.hash);
  if(releaseAsset)demand((u.hostname==='github.com'&&u.pathname.startsWith('/'+REPO+'/releases/download/'))||u.hostname==='release-assets.githubusercontent.com');
  else if(api)demand(u.hostname==='api.github.com'&&u.pathname.startsWith('/repos/'+REPO));
  else demand(next.startsWith(BASE)&&!u.search);
  const response=await fetch(next,{redirect:'manual',credentials:'omit',signal:AbortSignal.timeout(120000),headers:{'Accept-Encoding':'identity',Accept:api?'application/vnd.github+json':accepted.join(', '),...(api?{'X-GitHub-Api-Version':'2022-11-28'}:{})}});
  if(releaseAsset&&response.status===302){
   await response.body?.cancel();const location=response.headers.get('location');demand(location);next=new URL(location,next).href;continue;
  }
  demand(response.status===200&&!response.redirected&&response.url===next&&response.body);
  const type=response.headers.get('content-type')?.split(';')[0].trim().toLowerCase();demand(accepted.includes(type));
  const encoding=response.headers.get('content-encoding');demand(!encoding||encoding.toLowerCase()==='identity');
  const len=response.headers.get('content-length');if(len!==null)demand(/^[1-9][0-9]*$/.test(len)&&Number(len)<=limit);
  const chunks=[];let size=0;
  for await(const part of response.body){size+=part.length;demand(size<=limit);chunks.push(part);}
  demand(size>0&&(len===null||size===Number(len)));return Buffer.concat(chunks);
 }
 throw Error('Release redirect refused');
}
async function api(path){return JSON.parse((await body('https://api.github.com/repos/'+REPO+path,1024*1024,['application/json'],{api:true})).toString('utf8'));}
export async function build({p,out,readback=false}){
 const key=await readFile(join(ROOT,'manifest-public.pem'),'utf8'),data={};
 if(!readback){
  const repo=await api('');demand(repo.full_name===REPO&&repo.private===false);
  const release=await api('/releases/'+p.releaseId);
  demand(release.id===p.releaseId&&release.tag_name===p.tag&&release.immutable===true&&release.draft===false&&release.published_at);
  demand(Array.isArray(release.assets)&&release.assets.length===ROLES.length);
  const releases=await api('/releases?per_page=2');
  demand(Array.isArray(releases)&&releases.length===1&&releases[0].id===p.releaseId);
  const ref=await api('/git/ref/tags/'+encodeURIComponent(p.tag));
  let object=ref.object;
  if(object.type==='tag'){const tag=await api('/git/tags/'+object.sha);object=tag.object;}
  demand(object.type==='commit'&&object.sha===p.commit);
  for(const role of ROLES){
   const a=p.assets[role],found=release.assets.filter(x=>x.id===a.id);
   demand(found.length===1&&found[0].name===a.name&&found[0].size===a.size&&found[0].digest==='sha256:'+a.sha256&&found[0].state==='uploaded');
   const url='https://github.com/'+REPO+'/releases/download/'+p.tag+'/'+a.name;
   demand(found[0].browser_download_url===url);
   data[role]=await body(url,a.size,['application/octet-stream',...types(role)],{releaseAsset:true});
   demand(data[role].length===a.size&&hash(data[role])===a.sha256);
  }
 }else{
  for(const role of ROLES){const a=p.assets[role];data[role]=await body(BASE+sitePath(p,role),a.size,types(role));demand(data[role].length===a.size&&hash(data[role])===a.sha256);}
 }
 manifests(p,data,key);
 const original=await readFile(join(ROOT,'..','index.html'));demand(hash(original)===LANDING);
 const landing=releaseLanding(original,p);
 if(readback){const remote=await body(BASE,landing.length,['text/html']);demand(hash(remote)===hash(landing));return;}
 demand(!(await exists(out)));await mkdir(out);
 await writeFile(join(out,'index.html'),landing,{flag:'wx'});
 for(const role of [...ROLES.filter(r=>!r.endsWith('Manifest')),...ROLES.filter(r=>r.endsWith('Manifest'))]){
  const path=join(out,sitePath(p,role));await mkdir(dirname(path),{recursive:true});await writeFile(path,data[role],{flag:'wx'});
 }
 const actual=await files(out);demand(actual.size<=1000000000&&actual.count===7);
 console.log(JSON.stringify({verified:true,firstRelease:true,files:actual.count,bytes:actual.size,activation:false,signerReverified:false,publicationPerformed:false}));
}
export function releaseLanding(original,p){
 demand(hash(original)===LANDING);
 const ru='Проверенные файлы для скачивания пока не опубликованы. Когда сборки будут доступны, здесь появятся ссылки на них и контрольные суммы SHA-256.';
 const en='No verified downloads have been published yet. Download links and SHA-256 checksums will appear here when a release is available.';
 let html=original.toString('utf8');demand(html.includes(ru)&&html.includes(en));
 const links=['android','windows'].map(platform=>{
  const a=p.assets[platform+'Payload'],label=platform==='android'?'Android APK':'Windows ZIP';
  return '<p><a href="'+BASE+sitePath(p,platform+'Payload')+'">'+label+' · '+p.versionName+'+'+p.buildNumber+'</a><br>SHA-256: <code>'+a.sha256+'</code></p>';
 }).join('\n');
 html=html.replace(ru,'Проверенный выпуск '+p.versionName+'+'+p.buildNumber+'. Ссылки и контрольные суммы:');
 html=html.replace(en,'Verified Windows and Android beta downloads are listed above with their exact SHA-256 checksums.');
 html=html.replace('<section lang="en">',links+'<section lang="en">');
 return Buffer.from(html,'utf8');
}
async function exists(p){try{await lstat(p);return true;}catch(e){if(e.code==='ENOENT')return false;throw e;}}
async function files(dir){let size=0,count=0;for(const e of await readdir(dir,{withFileTypes:true})){const p=join(dir,e.name);demand(!e.isSymbolicLink());if(e.isDirectory()){const n=await files(p);size+=n.size;count+=n.count;}else{demand(e.isFile());size+=(await lstat(p)).size;count++;}}return{size,count};}
async function cli(){
 demand(process.env.GITHUB_REPOSITORY===REPO&&process.env.GITHUB_EVENT_NAME==='workflow_dispatch'&&process.env.GITHUB_REF==='refs/heads/main');
 demand(process.env.BEM_FREE_ALLOWANCE_CONFIRMED==='true');
 if(process.argv[2]==='verify-original-landing'){
  const html=await body(BASE,1237,['text/html']);demand(hash(html)===LANDING);return;
 }
 const bytes=await readFile(join(ROOT,'approved-release.json'));
 const p=policy(bytes,process.env.BEM_POLICY_SHA256,process.env.BEM_TAG);
 await build({p,out:resolve('_site'),readback:process.argv[2]==='readback'});
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url))cli().catch(()=>{console.error('BEM channel refused; no signer/installation/runtime authority granted.');process.exitCode=1;});
