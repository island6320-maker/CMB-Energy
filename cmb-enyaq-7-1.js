/* CMB Energy 7.1 Enyaq extension: local-only encrypted JSON import */
(()=>{'use strict';
const $=id=>document.getElementById(id);
const nav=document.querySelector('nav');const main=document.querySelector('main');
if(!nav||!main||$('enyaq'))return;
const button=document.createElement('button');button.type='button';button.dataset.page='enyaq';button.innerHTML='🔋<br>Enyaq';nav.append(button);
const section=document.createElement('section');section.className='page';section.id='enyaq';
section.innerHTML=`<div class="card accent"><h2>🔋 Min Enyaq</h2><p>Vælg din krypterede Škoda-fil. Dekryptering foregår kun på denne enhed.</p><label for="enyaqFile">Krypteret JSON-fil</label><input type="file" id="enyaqFile" accept=".json,application/json"><label for="enyaqPass">Privat adgangssætning</label><input id="enyaqPass" type="password" autocomplete="off"><button class="primary wide" id="enyaqRead" type="button">Vis bilens data</button><p id="enyaqMsg" aria-live="polite">Ingen data indlæst.</p><div class="grid"><div><small>Batteri</small><div class="metric" id="enyaqBattery">–</div></div><div><small>Rækkevidde</small><div class="metric" id="enyaqRange">–</div></div><div><small>Ladeeffekt</small><div class="metric" id="enyaqPower">–</div></div><div><small>Lademål</small><div class="metric" id="enyaqTarget">–</div></div></div><p><b>Ladestatus:</b> <span id="enyaqState">–</span></p><small id="enyaqUpdated"></small><p><small>Dette er en manuel visning. Ingen automatisk synkronisering eller fjernstyring.</small></p></div>`;
main.append(section);
button.addEventListener('click',()=>{document.querySelectorAll('nav button').forEach(x=>x.classList.toggle('on',x===button));document.querySelectorAll('.page').forEach(x=>x.classList.toggle('on',x===section))});
const decode=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const pick=(o,path)=>path.split('.').reduce((v,k)=>v?.[k],o);
$('enyaqRead').addEventListener('click',async()=>{const file=$('enyaqFile').files[0],pass=$('enyaqPass').value;if(!file||!pass){$('enyaqMsg').textContent='Vælg fil og indtast adgangssætning.';return}try{
const enc=JSON.parse(await file.text());const salt=decode(enc.salt),iv=decode(enc.nonce??enc.iv),cipher=decode(enc.ciphertext);
const base=await crypto.subtle.importKey('raw',new TextEncoder().encode(pass),'PBKDF2',false,['deriveKey']);
const key=await crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},base,{name:'AES-GCM',length:256},false,['decrypt']);
const plaintext=await crypto.subtle.decrypt({name:'AES-GCM',iv},key,cipher);
const data=JSON.parse(new TextDecoder().decode(plaintext));const charging=data.vehicle?.charging??data.charging??data;
const battery=pick(charging,'status.battery.stateOfChargeInPercent');const range=pick(charging,'status.battery.remainingCruisingRangeInMeters');const power=pick(charging,'status.chargePowerInKw');const target=pick(charging,'settings.targetStateOfChargeInPercent');const state=pick(charging,'status.state');const timestamp=charging.carCapturedTimestamp;
$('enyaqBattery').textContent=battery==null?'Ikke oplyst':battery+' %';$('enyaqRange').textContent=range==null?'Ikke oplyst':Math.round(range/1000)+' km';$('enyaqPower').textContent=power==null?'Ikke oplyst':power+' kW';$('enyaqTarget').textContent=target==null?'Ikke oplyst':target+' %';$('enyaqState').textContent=state??'Ikke oplyst';$('enyaqUpdated').textContent=timestamp?'Data fra bilen: '+new Date(timestamp).toLocaleString('da-DK'):'';
$('enyaqMsg').textContent=battery==null?'Dekrypteret, men batteriprocent mangler i filen.':'Data dekrypteret lokalt.';
}catch(e){$('enyaqMsg').textContent='Kunne ikke dekryptere filen. Kontrollér adgangssætning og filformat.'}finally{$('enyaqPass').value=''}
});
})();
