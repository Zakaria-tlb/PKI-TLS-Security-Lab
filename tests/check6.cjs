const assert=require('node:assert'), data=require('./data.json'), fs=require('fs');
class Element {
 constructor(){this.children=[];this.dataset={}}
 append(...a){this.children.push(...a)}
 replaceChildren(){this.children=[]}
 setAttribute(){}
 insertCell(){return this.insertRow()}
 insertRow(){let e=new Element;this.append(e);return e}
 click(){this.clicked=true}
}
const elements={}, tests=Object.keys(data).map(mode=>{let e=new Element;e.dataset.test=mode;return e});
let cache,download;
const localStorage={getItem:()=>cache,setItem:(k,v)=>cache=v};
const document={getElementById:id=>elements[id]??=new Element,createElement:()=>new Element,querySelectorAll:()=>tests};
let requests=0;const fetch=async url=>{requests++;return {ok:true,json:async()=>data[url.split('/').pop()]}};
const confirm=()=>true;
URL.createObjectURL=b=>{download=b;return 'blob:test'};
const window={matchMedia:()=>({matches:false})};
let timer;
const setTimeout=(fn,ms)=>{if(ms===4500)timer=fn;return 1}, clearTimeout=()=>timer=null;
const t5=new Element;t5.dataset.test='mitm';
const load=()=>eval(fs.readFileSync(__dirname+'/ui.js','utf8'));
(async()=>{
 load();
 for(const [i,b] of tests.entries()){
   await b.onclick();
   const steps=elements.etapes.children;
   assert.equal(steps.length,i==3?7:6);
   assert.equal(steps[[5,2,3,5][i]].className,i?'non':'ok');
   assert.equal(JSON.parse(cache).length,i+1);
 }
 assert(!cache.includes('Bonjour'));tests.push(t5);load();assert.equal(elements.journal.children.length,4);
 elements.csv.onclick();assert.equal((await download.text()).split('\r\n').length,5);
 document.getElementById('message').value='RDV 10h';
document.getElementById('alternative').value='RDV 16h';
await t5.onclick();assert.equal(elements.scene.dataset.phase,'depart');assert(timer);
timer();assert.equal(elements.scene.dataset.phase,'modifie');
assert.equal(elements.copie.textContent,'RDV 16h');
timer();assert.equal(elements.scene.dataset.phase,'livre');
timer();assert.equal(elements.scene.dataset.phase,'0');
assert(!elements.copie.textContent.includes('16h'));timer();
elements.lecture.onclick();assert(!timer);
elements.suivant.onclick();elements.suivant.onclick();elements.suivant.onclick();
assert.equal(elements.scene.dataset.phase,'4');assert.equal(JSON.parse(cache).length,5);
elements.precedent.onclick();elements.suivant.onclick();assert.equal(JSON.parse(cache).length,5);
elements.rejouer.onclick();for(let i=0;i<7;i++)timer();
assert.equal(requests,4);assert(!cache.includes('RDV'));assert(!elements.conclusion.hidden);assert(elements.copie.textContent.includes('bloqué'));assert.equal(JSON.parse(cache).length,6);
elements.csv.onclick();assert((await download.text()).includes('MITM simulé'));
await t5.onclick();await tests[0].onclick();assert(!timer);assert(elements.scene.hidden);assert.equal(requests,5);
console.log('T5 OK');elements.vider.onclick();assert.equal(cache,'[]');console.log('4 scénarios, historique, export CSV et suppression OK');
})();
