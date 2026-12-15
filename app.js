import {steps} from "./questionnaire.js";
import {config} from "./config.js";
import {encryptAnswers,b64,unb64,publicKeyId} from "./crypto.js";
const root=document.querySelector("#root");
const allFields=steps.flatMap(s=>s.groups.flatMap(g=>g.fields));
const last=steps.length;
let storageName, draftSecret, revision=0;
let code="", label="", online=false, answers={}, step=0, persist=false, restored=false, consent=false, id="", envelope=null, busy=false, draftNotice="";
const present=v=>Array.isArray(v)?v.length>0:typeof v==="string"&&v.trim()!=="";
const nFilled=()=>allFields.filter(f=>present(answers[f.id])).length;
function el(tag,cls,txt){let e=document.createElement(tag);if(cls)e.className=cls;if(txt!==undefined)e.textContent=txt;return e}
function button(txt,cls,onClick,disabled=false){let b=el("button",cls,txt);b.type="button";b.disabled=disabled;b.addEventListener("click",onClick);return b}
function add(parent,...children){for(const child of children)if(child)parent.append(child);return parent}
function setScreen(node){root.replaceChildren(node);window.scrollTo({top:0,behavior:"instant"})}
function showError(node,msg){let e=node.querySelector(".error");if(!e){e=el("div","error");e.setAttribute("role","alert");node.append(e)}e.textContent=msg}
function download(name,value){const a=el("a");const url=URL.createObjectURL(new Blob([JSON.stringify(value,null,2)],{type:"application/json"}));a.href=url;a.download=name;a.click();setTimeout(()=>URL.revokeObjectURL(url),1000)}
function downloadEncrypted(){if(envelope)download("family-answer-"+id+".encrypted.json",envelope)}
async function api(action,payload){
 if(!config.endpoint)throw Error("Сервис отправки пока не настроен.");
 const controller=new AbortController();const timer=setTimeout(()=>controller.abort(),35000);
 try{
  const res=await fetch(config.endpoint,{method:"POST",mode:"cors",credentials:"omit",headers:{"Content-Type":"text/plain;charset=UTF-8"},body:JSON.stringify({action,...payload}),signal:controller.signal,referrerPolicy:"no-referrer"});
  const data=await res.json();if(!res.ok||!data.ok){const err=Error(data.error||"Не удалось соединиться с сервисом.");err.denied=data.denied===true||res.status===401||res.status===403;throw err}return data;
 }finally{clearTimeout(timer)}
}
const encode=v=>new TextEncoder().encode(v);
function notice(message){
 draftNotice=message;
 document.querySelectorAll(".draft .hint,.mobile-draft .hint").forEach(e=>e.textContent=message);
}
function forgetDraft(){
 revision++;persist=false;draftNotice="";
 try{localStorage.removeItem(storageName)}catch{notice("Браузер не подтвердил удаление черновика.")}
}
async function saveDraft(){
 if(!persist)return;
 const current=++revision;
 try{
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const plain=encode(JSON.stringify({answers,step}));
  const data=await crypto.subtle.encrypt({name:"AES-GCM",iv},draftSecret,plain);
  if(current!==revision||!persist)return;
  localStorage.setItem(storageName,JSON.stringify([b64(iv),b64(data)]));
  notice("Черновик зашифрован. Для продолжения снова откройте свою ссылку в этом браузере.")
 }catch{if(current===revision)notice("Не удалось сохранить черновик. Не закрывайте страницу.")}
}
async function setupSession(invite,person,fingerprint){
 const material=await crypto.subtle.importKey("raw",encode(invite),"HKDF",false,["deriveKey"]);
 draftSecret=await crypto.subtle.deriveKey({name:"HKDF",hash:"SHA-256",salt:encode(config.keyId),info:encode("family-draft-v3")},material,{name:"AES-GCM",length:256},false,["decrypt","encrypt"]);
 storageName="family-draft-v3-"+fingerprint;
 code=invite;label=person;online=!!config.endpoint;answers={relation:person};id=crypto.randomUUID();step=0;persist=false;restored=false;consent=false;envelope=null;
 try{
  const raw=localStorage.getItem(storageName);
  if(raw){
   const [iv,data]=JSON.parse(raw);
   const plain=await crypto.subtle.decrypt({name:"AES-GCM",iv:unb64(iv)},draftSecret,unb64(data));
   const d=JSON.parse(new TextDecoder().decode(plain));
   answers=d.answers;step=Math.max(0,Math.min(last,Number(d.step)||0));persist=true;restored=true;
  }
 }catch{draftNotice="Не удалось прочитать черновик в этом браузере."}
 render();
}
function gate(message=""){
 const box=el("section","gate");add(box,el("p","eyebrow","Семейное приглашение"),el("h1","","Анкета об истории нашей семьи"),el("p","","Чтобы заполнить анкету, откройте персональную ссылку или введите код приглашения, который прислал Григорий."));
 const field=el("input");field.type="password";field.id="invitation";field.placeholder="Вставьте код";field.autocomplete="off";const gateLabel=el("label","","Код приглашения");gateLabel.htmlFor=field.id;
 add(box,gateLabel,field,button("Открыть анкету","primary",()=>verify(field.value.trim())));
 field.addEventListener("keydown",e=>{if(e.key==="Enter")verify(field.value.trim())});
 if(message)showError(box,message);setScreen(box)
}
async function verify(invite){
 if(!invite||invite.length<30||invite.length>256)return gate("Проверьте код приглашения.");
 try{
  const fingerprint=Array.from(new Uint8Array(await crypto.subtle.digest("SHA-256",encode(invite))),v=>v.toString(16).padStart(2,"0")).join("");
  const entry=config.invites.find(v=>v.hash===fingerprint);
  if(!entry)return gate("Этот код недействителен. Попросите Григория прислать новую ссылку.");
  if(await publicKeyId(config.publicKey)!==config.keyId)throw Error();
  await setupSession(invite,entry.label,fingerprint);
 }catch{gate("Не удалось открыть анкету. Попробуйте современный браузер или обратитесь к Григорию.")}
}
function update(f,v){answers[f.id]=v;if(envelope)id=crypto.randomUUID();envelope=null;saveDraft();const count=document.querySelector(".filled-count");if(count)count.textContent=nFilled()+" ответов"}
function fieldView(f){
 if(f.kind==="radio"||f.kind==="checkbox"){
  const field=el("fieldset","field"), legend=el("legend","",f.label);add(field,legend);
  if(f.hint)add(field,el("p","hint",f.hint));
  const checks=f.kind==="checkbox", choices=el("div",checks?"choices stacked":"choices");
  for(const o of f.options||[]){
   const lbl=el("label","choice"),input=el("input");input.type=checks?"checkbox":"radio";input.name=f.id;input.value=o;input.checked=checks?Array.isArray(answers[f.id])&&answers[f.id].includes(o):answers[f.id]===o;
   input.addEventListener("change",()=>{if(checks){const current=Array.isArray(answers[f.id])?answers[f.id]:[];update(f,input.checked?[...current,o]:current.filter(x=>x!==o))}else if(input.checked)update(f,o)});
   add(lbl,input,el("span","",o));add(choices,lbl)
  }
  add(field,choices);if(!checks)add(field,button("Снять выбор","text-btn",()=>{update(f,"");for(const i of choices.querySelectorAll("input"))i.checked=false}));return field
 }
 const field=el("div","field"),lbl=el("label","",f.label);if(f.required)add(lbl,el("span","required"," *"));lbl.htmlFor="f-"+f.id;add(field,lbl);
 if(f.hint){let h=el("p","hint",f.hint);h.id="hint-"+f.id;add(field,h)}
 const input=el(f.kind==="text"?"input":"textarea");if(f.kind==="text")input.type="text";else input.rows=3;
 input.id="f-"+f.id;input.maxLength=f.id==="name"?250:12000;input.placeholder="Ваш ответ";input.value=typeof answers[f.id]==="string"?answers[f.id]:"";if(f.hint)input.setAttribute("aria-describedby","hint-"+f.id);if(f.required)input.setAttribute("aria-required","true");
 input.addEventListener("input",()=>update(f,input.value));add(field,input);return field
}
function groupView(g,i){
 if(g.collapsible){const d=el("details","person");if(i===0&&step===1)d.open=true;const count=g.fields.filter(f=>present(answers[f.id])).length;add(d,el("summary","",g.title+(count?" — "+count+" ответов":"")));const body=el("div","person-content");if(g.description)add(body,el("p","hint",g.description));for(const f of g.fields)add(body,fieldView(f));add(d,body);return d}
 const body=el("section","section-group");add(body,el("h2","",g.title));for(const f of g.fields)add(body,fieldView(f));return body
}
function draftControl(cls){
 const d=el("div",cls),lbl=el("label","check"),check=el("input");check.type="checkbox";check.checked=persist;
 const hint=el("p","hint",draftNotice||"Черновик зашифрован. Для продолжения откройте свою ссылку в том же браузере.");
 check.addEventListener("change",()=>{persist=check.checked;restored=false;if(persist){saveDraft()}else{forgetDraft();draftNotice="Сохранение черновика выключено."}document.querySelectorAll(".draft .check input,.mobile-draft .check input").forEach(i=>i.checked=persist);hint.textContent=draftNotice});
 add(lbl,check,el("span","","Сохранять черновик на этом устройстве"));add(d,lbl,hint);if(nFilled()>0)add(d,button("Очистить черновик","text-btn",()=>{if(confirm("Удалить введённые ответы с этого устройства?")){forgetDraft();answers=label?{relation:label}:{};step=0;persist=false;restored=false;consent=false;envelope=null;id=crypto.randomUUID();render()}}));return d
}
function go(next){if(next>step&&!present(answers.name)){step=0;render("Укажите имя, чтобы организатор мог узнать вашу анкету.");document.querySelector("#f-name")?.focus();return}step=next;saveDraft();render()}
function review(card){
 const notice=el("div","notice",nFilled()+" заполненных полей. Можно вернуться к любому разделу.");
 add(card,notice);
 for(const [i,s] of steps.entries()){
  const d=el("details","review"),fields=s.groups.flatMap(g=>g.fields).filter(f=>present(answers[f.id]));
  add(d,el("summary","",s.short+" — "+fields.length+" ответов"));const body=el("div","review-body");
  for(const g of s.groups){const filled=g.fields.filter(f=>present(answers[f.id]));if(!filled.length)continue;add(body,el("h3","",g.title));for(const f of filled){const row=el("div","review-row");add(row,el("strong","",f.label),el("p","",Array.isArray(answers[f.id])?answers[f.id].join("; "):answers[f.id]));add(body,row)}}
  add(body,button("Изменить раздел","secondary",()=>go(i)));add(d,body);add(card,d)
 }
 const lbl=el("label","check consent"),input=el("input");input.type="checkbox";input.checked=consent;input.addEventListener("change",()=>{consent=input.checked;document.querySelector("#submit").disabled=!consent||busy});
 add(lbl,input,el("span","","Я добровольно передаю эти ответы Григорию для исследования нашей семьи. При автоматической отправке Google Apps Script передаст зашифрованные ответы в закрытый архив GitHub. Я понимаю, что Григорий может расшифровать их и использовать для архивных поисков, в том числе с помощью ИИ."));add(card,lbl)
}
function render(message=""){
 const shell=el("div","shell"),side=el("aside","sidebar"),sideInner=el("div","side-inner");
 add(sideInner,el("p","eyebrow","Семейная анкета"),el("h1","","История нашей семьи"),el("p","","Помогите восстановить нашу родословную, найти родственников и разобраться в происхождении семьи."));
 const nav=el("nav","steps");nav.setAttribute("aria-label","Разделы анкеты");
 for(const [i,title] of [...steps.map(s=>s.short),"Проверка и отправка"].entries()){const b=button("",step===i?"step active":"step",()=>go(i));if(step===i)b.setAttribute("aria-current","step");add(b,el("span","step-num",String(i+1)),el("span","",title));add(nav,b)}
 add(sideInner,nav,draftControl("draft"));add(side,sideInner);add(shell,side);
 const main=el("section","main-col");
 add(main,el("p","mobile-info","Анкета об истории нашей семьи"));
 const progress=el("div","progress-row");add(progress,el("span","","Раздел "+(step+1)+" из "+(last+1)),el("span","filled-count",nFilled()+" ответов"));add(main,progress);
 const tr=el("div","track"),fill=el("div");fill.style.width=((step+1)/(last+1)*100)+"%";add(tr,fill);add(main,tr);
 if(step===0){if(label)add(main,el("div","notice","Персональное приглашение: "+label));add(main,el("div","notice","Указывайте всё, что знаете. Неизвестные сведения можно пропускать. Не вводите номера паспортов, личные идентификаторы и лишние конфиденциальные данные."))}
 if(!online)add(main,el("div","notice","Отправка через интернет пока недоступна. После заполнения можно будет скачать зашифрованный файл."));
 if(restored)add(main,el("div","notice","Восстановлен сохранённый черновик."));
 const card=el("article","card"),head=el("div","card-head");
 add(head,el("h1","",step===last?"Проверьте ответы":steps[step].title),el("p","",step===last?"Проверьте сведения перед отправкой.":steps[step].description));add(card,head);
 if(step===last)review(card);else steps[step].groups.forEach((g,i)=>add(card,groupView(g,i)));add(main,card);
 if(message)showError(main,message);
 add(main,draftControl("mobile-draft"));const actions=el("div","action-row");add(actions,button("Назад","secondary",()=>go(step-1),step===0||busy));
 if(step<last)add(actions,button(step===last-1?"Проверить ответы":"Далее","primary",()=>go(step+1),busy));
 else {const b=button(online?"Отправить анкету":"Зашифровать анкету","primary",submit,!consent||busy);b.id="submit";add(actions,b)}
 add(main,actions,el("div","footer","Ваши ответы не записываются на GitHub в открытом виде."));add(shell,main);setScreen(shell)
}
async function submit(){
 if(busy||!consent)return;
 if(!present(answers.name)){go(0);return}
 busy=true;root.inert=true;let sent=false;let error="";
 const b=document.querySelector("#submit");if(b){b.disabled=true;b.textContent="Шифруем и отправляем…"}
 try{
  if(!envelope){
   const payload={version:1,id,createdAt:new Date().toISOString(),invited_as:label,answers};
   if(new TextEncoder().encode(JSON.stringify(payload)).length>400000)throw Error("Анкета слишком большая. Сократите часть очень длинных ответов.");
   envelope=await encryptAnswers(payload,config.publicKey,id,config.keyId)
  }
  if(!online)throw Error("Передайте сохранённый файл Григорию лично.");
  const receipt=await api("submit",{invite:code,envelope});if(receipt.id!==id)throw Error("Подтверждение отправки не получено.");sent=true
 }catch(e){error=e.message||"Отправка не удалась."}finally{busy=false;root.inert=false}
 if(sent){forgetDraft();persist=false;showComplete(true)}
 else if(envelope){showComplete(false,error)}
 else render(error)
}
function showComplete(sent,error=""){
 const box=el("section","gate");
 add(box,el("div","large-check",sent?"✓":"!"),el("p","eyebrow",sent?"Анкета получена":"Анкета зашифрована"),el("h1","",sent?"Спасибо за помощь!":"Сохраните файл с ответами"),el("p","",sent?"Ваши зашифрованные ответы отправлены Григорию. Можно скачать копию.":"Автоматическая отправка пока недоступна. Скачайте зашифрованный файл и отправьте его Григорию в мессенджере."));
 if(error)add(box,el("p","hint",error));
 add(box,button("Скачать зашифрованную анкету","primary",downloadEncrypted));
 if(!sent)add(box,button("Повторить отправку","secondary",submit),button("Вернуться к ответам","text-btn",()=>{step=last;render()}));
 else add(box,button("Заполнить новую анкету","secondary",()=>{answers=label?{relation:label}:{};id=crypto.randomUUID();envelope=null;step=0;persist=false;restored=false;consent=false;render()}));
 setScreen(box)
}
let initial="";
try{initial=new URLSearchParams(location.hash.slice(1)).get("invite")||"";if(location.hash)history.replaceState(null,"",location.pathname+location.search)}catch{}
if(!config.publicKey||!config.keyId||!config.invites?.length){
 const box=el("section","gate");add(box,el("p","eyebrow","Семейная анкета"),el("h1","","Сайт готовится к запуску"),el("p","","Григорий пришлёт персональную ссылку, когда настройка безопасной отправки завершится."));setScreen(box)
}else if(initial)verify(initial);else gate();
