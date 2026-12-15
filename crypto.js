// Web Crypto native primitives. No external library or network call is used here.
const te = new TextEncoder();
const td = new TextDecoder();
export function b64(bytes){
  const arr = new Uint8Array(bytes); let out = "";
  for(let i=0;i<arr.length;i+=0x8000)out+=String.fromCharCode(...arr.subarray(i,i+0x8000));
  return btoa(out);
}
export function unb64(str){return Uint8Array.from(atob(str),c=>c.charCodeAt(0))}
const aad=(id,keyId)=>te.encode("family-history/v1/"+id+"/"+keyId);
export async function publicKeyId(jwk){
  const canonical=JSON.stringify({e:jwk.e,kty:jwk.kty,n:jwk.n});
  const hash=await crypto.subtle.digest("SHA-256",te.encode(canonical));
  return Array.from(new Uint8Array(hash),x=>x.toString(16).padStart(2,"0")).join("");
}
export async function encryptAnswers(value, publicJwk, id, keyId){
  if(!publicJwk||typeof keyId!=="string"||keyId!==await publicKeyId(publicJwk))throw new Error("Публичный ключ анкеты не настроен.");
  const rsa=await crypto.subtle.importKey("jwk",publicJwk,{name:"RSA-OAEP",hash:"SHA-256"},false,["encrypt"]);
  const aes=await crypto.subtle.generateKey({name:"AES-GCM",length:256},true,["encrypt"]);
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const encrypted=await crypto.subtle.encrypt({name:"AES-GCM",iv,additionalData:aad(id,keyId)},aes,te.encode(JSON.stringify(value)));
  const wrapped=await crypto.subtle.encrypt({name:"RSA-OAEP"},rsa,await crypto.subtle.exportKey("raw",aes));
  return {version:1,id,keyId,algorithm:"RSA-OAEP-3072+AES-256-GCM",iv:b64(iv),key:b64(wrapped),ciphertext:b64(encrypted)};
}
export async function decryptAnswers(envelope,privateJwk,expectedKeyId){
  if(envelope.version!==1||envelope.keyId!==expectedKeyId||envelope.algorithm!=="RSA-OAEP-3072+AES-256-GCM")throw new Error("Формат или ключ анкеты не совпадает.");
  const rsa=await crypto.subtle.importKey("jwk",privateJwk,{name:"RSA-OAEP",hash:"SHA-256"},false,["decrypt"]);
  const keyBytes=await crypto.subtle.decrypt({name:"RSA-OAEP"},rsa,unb64(envelope.key));
  const aes=await crypto.subtle.importKey("raw",keyBytes,{name:"AES-GCM"},false,["decrypt"]);
  const plaintext=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(envelope.iv),additionalData:aad(envelope.id,envelope.keyId)},aes,unb64(envelope.ciphertext));
  return JSON.parse(td.decode(plaintext));
}
