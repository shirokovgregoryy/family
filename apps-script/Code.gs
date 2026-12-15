/*
 * Family questionnaire relay, Google Apps Script.
 * The only accepted data are encrypted envelopes and random invitations.
 * Set GITHUB_TOKEN in Project Settings > Script properties.
 * Never put the token or private decryption key in public source.
 */
const DEFAULT_SETTINGS_ = {
  "keyId": "a826560d9a14dac21d9d91f2433c696a94522d0d88ddf1dce3d39cf16f4ab08b",
  "invites": [
    {
      "hash": "31f43598c7636920464e4156e4a4b33450517205e9d97d67c6803998b6774e28",
      "label": "Мама"
    },
    {
      "hash": "62cbf752f52b2685ff976e51becec1c6e149e076630c2a46f048fc682f0bebe7",
      "label": "Папа"
    },
    {
      "hash": "b57de05e94d8484b158f93997d04ac29e8efe5fd6cdbc561bc6c9059b163e56c",
      "label": "Бабушка"
    },
    {
      "hash": "532980b5012cd629ac393b6cdbc146817dd6ab8690299682fbe6cef1a9cf160d",
      "label": "Дедушка"
    },
    {
      "hash": "4b700724c87ad5d253d85da343af507f4fb7ae4a0cc82da1e0d79480552d882d",
      "label": "Дядя"
    }
  ]
};
const REPO_ = 'shirokovgregoryy/family-data';
const UUID_ = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
const HASH_ = /^[0-9a-f]{64}$/;
const ALG_ = 'RSA-OAEP-3072+AES-256-GCM';
const MAX_BODY_ = 570000;
const MAX_CIPHER_ = 400016;

function doGet() {
  return result_({ok:true, service:'family-relay-v1'});
}
function doPost(e) {
  try {
    const body = e && e.postData && e.postData.contents;
    if (typeof body !== 'string' || body.length > MAX_BODY_) return result_({ok:false,error:'Неверный размер запроса.'});
    const request = JSON.parse(body);
    if (!request || (request.action !== 'access' && request.action !== 'submit')) return result_({ok:false,error:'Неверное действие.'});
    const settings = settings_();
    const label = invitation_(request.invite, settings.invites);
    if (!label) return result_({ok:false,denied:true,error:'Неверный код приглашения.'});
    if (request.action === 'access') return result_({ok:true,label:label});
    const envelope = envelope_(request.envelope, settings.keyId);
    if (!envelope) return result_({ok:false,error:'Некорректная зашифрованная анкета.'});
    const lock = LockService.getScriptLock();
    if (!lock.tryLock(7000)) return result_({ok:false,error:'Сервис занят. Повторите отправку.'});
    try {
      const cache = CacheService.getScriptCache();
      const rateKey = 'submit-' + hash_(request.invite);
      const count = Number(cache.get(rateKey) || 0);
      if (count >= 15) return result_({ok:false,error:'Слишком много отправок. Повторите через 10 минут.'});
      cache.put(rateKey, String(count+1), 600);
      write_(envelope, settings.token);
      return result_({ok:true,id:envelope.id});
    } finally { lock.releaseLock(); }
  } catch (error) {
    // Never log request bodies, invitations, GitHub tokens or response data.
    return result_({ok:false,error:'Не удалось сохранить ответы. Повторите отправку или скачайте зашифрованный файл.'});
  }
}
function result_(value) {
  return ContentService.createTextOutput(JSON.stringify(value)).setMimeType(ContentService.MimeType.JSON);
}
function settings_() {
  const props = PropertiesService.getScriptProperties();
  const settings = JSON.parse(props.getProperty('SETTINGS_JSON') || JSON.stringify(DEFAULT_SETTINGS_));
  const token = props.getProperty('GITHUB_TOKEN');
  if (!token || !HASH_.test(settings.keyId || '') || !Array.isArray(settings.invites) || !settings.invites.length || settings.invites.length>50) throw Error('Setup required');
  if (settings.invites.some(function(x){return !x || !HASH_.test(x.hash || '') || typeof x.label !== 'string' || x.label.length>50 || !x.label;})) throw Error('Invalid settings');
  return {keyId:settings.keyId,invites:settings.invites,token:token};
}
function hash_(value) {
  return Utilities.computeDigest(Utilities.DigestAlgorithm.SHA_256,value,Utilities.Charset.UTF_8).map(function(b){return ('0'+((b+256)%256).toString(16)).slice(-2);}).join('');
}
function invitation_(value,invites) {
  if(typeof value!=='string' || value.length<30 || value.length>256) return null;
  const digest=hash_(value);
  for (let i=0;i<invites.length;i++) {
    let diff=0; const expected=invites[i].hash;
    for(let j=0;j<64;j++) diff |= digest.charCodeAt(j)^expected.charCodeAt(j);
    if(!diff) return invites[i].label;
  }
  return null;
}
function decoded_(value,max) {
  if(typeof value!=='string' || value.length>Math.ceil(max/3)*4) return null;
  // Do not apply a large repeated-group regular expression to untrusted ciphertext.
  if(value.length%4 || /[^A-Za-z0-9+/=]/.test(value) || !/^[A-Za-z0-9+/]*={0,2}$/.test(value)) return null;
  try {
    const bytes=Utilities.base64Decode(value);
    return bytes.length<=max && Utilities.base64Encode(bytes)===value ? bytes : null;
  } catch { return null; }
}
function envelope_(v,keyId) {
  if(!v || v.version!==1 || v.algorithm!==ALG_ || v.keyId!==keyId || typeof v.id!=='string' || !UUID_.test(v.id)) return null;
  const iv=decoded_(v.iv,12), k=decoded_(v.key,384), data=decoded_(v.ciphertext,MAX_CIPHER_);
  if(!iv || iv.length!==12 || !k || k.length!==384 || !data || data.length<16) return null;
  return {version:1,id:v.id.toLowerCase(),keyId:v.keyId,algorithm:ALG_,iv:v.iv,key:v.key,ciphertext:v.ciphertext};
}
function github_(url, token, method, body) {
  const options={method:method,headers:{Authorization:'Bearer '+token,Accept:'application/vnd.github+json','X-GitHub-Api-Version':'2022-11-28'},muteHttpExceptions:true,followRedirects:false};
  if(body){options.contentType='application/json';options.payload=JSON.stringify(body);}
  return UrlFetchApp.fetch(url,options);
}
function write_(data,token) {
  const base='https://api.github.com/repos/'+REPO_;
  const repo=github_(base,token,'get');
  if(repo.getResponseCode()!==200) throw Error('Repo inaccessible');
  const metadata=JSON.parse(repo.getContentText());
  if(metadata.private!==true || String(metadata.full_name).toLowerCase()!==REPO_.toLowerCase()) throw Error('Not private');
  const path=base+'/contents/responses/'+data.id+'.encrypted.json';
  const serialized=JSON.stringify(data,null,2)+'\n';
  const content=Utilities.base64Encode(serialized,Utilities.Charset.UTF_8);
  const result=github_(path,token,'put',{message:'Add encrypted family questionnaire',content:content,branch:'main'});
  if([200,201].includes(result.getResponseCode())) return;
  // A retry after a lost acknowledgement may be a duplicate; never overwrite.
  if([409,422].includes(result.getResponseCode())) {
    const existing=github_(path+'?ref=main',token,'get');
    if(existing.getResponseCode()===200) {
      const file=JSON.parse(existing.getContentText());
      if(typeof file.content==='string' && file.content.replace(/\s/g,'')===content) return;
    }
  }
  throw Error('Save failed');
}
// Run manually from the editor after setting properties, to authorize UrlFetch and check access.
function checkSetup() {
  const settings=settings_();
  const result=github_('https://api.github.com/repos/'+REPO_,settings.token,'get');
  if(result.getResponseCode()!==200) throw Error('GitHub access denied');
  const meta=JSON.parse(result.getContentText());
  if(meta.private!==true || String(meta.full_name).toLowerCase()!==REPO_.toLowerCase()) throw Error('Repository must be private');
  return 'OK';
}
