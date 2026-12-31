/* Veltrix premium website effects — reel Dha1yV5uhTb (Part 3), original implementation.
   1 parallax layers · 2 scroll video · 3 link preview · 4 rising lines · 5 hero zoom
   6 circle reveal · 7 film grain · 8 curved text · 9 logo-to-menu · 10 sticky section titles */
(function(){
'use strict';
if(window.__veltrixPremium)return;window.__veltrixPremium=true;
var script=document.currentScript||{};
var name=(script.dataset&&script.dataset.name)||document.title.split(/[—|-]/)[0].trim()||'Veltrix';
var reduced=matchMedia('(prefers-reduced-motion: reduce)').matches;
var saveData=!!(navigator.connection&&navigator.connection.saveData);
var lowPower=document.body&&(document.body.classList.contains('low-power')||document.body.classList.contains('save-data'));
var motion=!reduced&&!saveData&&!lowPower;
function el(tag,cls,html){var e=document.createElement(tag);if(cls)e.className=cls;if(html!=null)e.innerHTML=html;return e;}
function esc(s){return String(s).replace(/[&<>"']/g,function(c){return{'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c];});}
function init(){
 /* 7 film grain + 6 circle reveal intro */
 if(motion){document.body.appendChild(el('div','vx-grain'));var cr=el('div','vx-circle-reveal');document.body.appendChild(cr);setTimeout(function(){cr.remove();},1300);}
 /* 8 curved text badge + 2 scroll-video canvas + 9 logo transforms into menu */
 var badge=el('button','vx-badge');badge.type='button';badge.setAttribute('aria-label',name+' menu');badge.setAttribute('aria-expanded','false');
 var curved=(name+' • VELTRIX SOLUTIONS • ').toUpperCase();
 badge.innerHTML='<svg viewBox="0 0 100 100" aria-hidden="true"><defs><path id="vx-curve" d="M50,50 m-37,0 a37,37 0 1,1 74,0 a37,37 0 1,1 -74,0"/></defs><text><textPath href="#vx-curve">'+esc(curved)+'</textPath></text></svg><canvas width="92" height="92" aria-hidden="true"></canvas><span class="vx-menu-icon" aria-hidden="true">☰</span>';
 document.body.appendChild(badge);
 var menu=el('nav','vx-menu');menu.setAttribute('aria-label',name+' quick menu');
 var seen={},links=[];
 document.querySelectorAll('header a[href],nav a[href]').forEach(function(a){
   var t=(a.textContent||'').trim().replace(/\s+/g,' '),h=a.getAttribute('href');
   if(!t||!h||h==='#'||seen[h+t]||links.length>=8)return;seen[h+t]=1;links.push({t:t,h:h});
 });
 if(!links.length)links=[{t:'Home',h:'./'},{t:'Veltrix Solutions',h:'https://pro451.github.io/'}];
 menu.innerHTML='<b>'+esc(name)+'</b>'+links.map(function(l){return '<a href="'+esc(l.h)+'">'+esc(l.t)+'</a>';}).join('');
 document.body.appendChild(menu);
 badge.addEventListener('click',function(){var open=menu.classList.toggle('vx-open');badge.setAttribute('aria-expanded',String(open));});
 document.addEventListener('click',function(e){if(!menu.contains(e.target)&&!badge.contains(e.target)){menu.classList.remove('vx-open');badge.setAttribute('aria-expanded','false');}});
 /* 10 sticky section title */
 var sticky=el('div','vx-sticky-title');sticky.setAttribute('aria-hidden','true');document.body.appendChild(sticky);
 /* 3 link preview (fine pointer only) */
 var preview=null;
 if(matchMedia('(pointer:fine)').matches){
  preview=el('div','vx-link-preview');document.body.appendChild(preview);
  document.addEventListener('mouseover',function(e){
   var a=e.target.closest&&e.target.closest('a[href]');if(!a||menu.contains(a)){preview.classList.remove('vx-show');return;}
   var t=(a.textContent||a.getAttribute('aria-label')||'Open link').trim().replace(/\s+/g,' ').slice(0,80);
   var dest=a.href;try{var u=new URL(a.href);dest=u.hostname+(u.pathname==='/'?'':u.pathname);}catch(_){}
   preview.innerHTML='<b>'+esc(t||'Open link')+'</b><span>'+esc(dest)+'</span>';
   var r=a.getBoundingClientRect();
   preview.style.left=Math.min(Math.max(10,r.left),innerWidth-270)+'px';
   preview.style.top=(r.bottom+10>innerHeight-110?Math.max(10,r.top-104):r.bottom+10)+'px';
   preview.classList.add('vx-show');
  });
  document.addEventListener('mouseout',function(e){if(e.target.closest&&e.target.closest('a[href]'))preview.classList.remove('vx-show');});
 }
 /* 4 rising lines + 6 circle reveal on images */
 var io=('IntersectionObserver' in window)?new IntersectionObserver(function(es){es.forEach(function(en){if(en.isIntersecting){en.target.classList.add('vx-in');io.unobserve(en.target);}});},{threshold:.12}):null;
 function arm(){
  document.querySelectorAll('h2,h3').forEach(function(h){if(h.dataset.vx)return;h.dataset.vx='1';if(motion&&io){h.classList.add('vx-rise');io.observe(h);}});
  document.querySelectorAll('img').forEach(function(im){if(im.dataset.vx)return;im.dataset.vx='1';if(motion&&io&&im.getBoundingClientRect().width>140){im.classList.add('vx-circle-img');io.observe(im);}});
 }
 arm();
 if('MutationObserver' in window){var mt;new MutationObserver(function(){clearTimeout(mt);mt=setTimeout(arm,400);}).observe(document.body,{childList:true,subtree:true});}
 /* 2 scroll video: badge canvas frame + any real <video> scrubbed by scroll */
 var canvas=badge.querySelector('canvas'),ctx=canvas.getContext('2d');
 function drawScene(p){
  var w=92,h=92;ctx.clearRect(0,0,w,h);
  var sky=ctx.createLinearGradient(0,0,0,h);sky.addColorStop(0,'#0d2b33');sky.addColorStop(1,'#d4af37');
  ctx.fillStyle=sky;ctx.fillRect(0,0,w,h);
  ctx.fillStyle='#f7e7b4';ctx.beginPath();ctx.arc(14+p*64,58-p*34,10,0,7);ctx.fill();
  ctx.fillStyle='rgba(10,16,20,.88)';
  for(var i=0;i<4;i++){var bh=18+i*9+Math.sin(p*6+i)*4;ctx.fillRect(i*24-4,h-bh,28,bh);}
  ctx.strokeStyle='rgba(255,255,255,.85)';ctx.lineWidth=3;ctx.beginPath();
  ctx.moveTo(18,64);ctx.lineTo(38,44+p*8);ctx.lineTo(52,56);ctx.lineTo(76,30+p*10);ctx.stroke();
 }
 drawScene(0);
 /* 1 parallax layers + 5 hero zoom + sticky title + menu mode, one rAF */
 var ticking=false,lastHero=null;
 function onScroll(){
  if(ticking)return;ticking=true;
  requestAnimationFrame(function(){
   ticking=false;
   var y=scrollY||0,max=Math.max(1,document.documentElement.scrollHeight-innerHeight),p=Math.min(1,y/max);
   drawScene(p);
   document.querySelectorAll('video').forEach(function(v){if(v.duration&&isFinite(v.duration)){try{v.pause();v.currentTime=p*v.duration;}catch(_){}}});
   badge.classList.toggle('vx-menu-mode',y>320);
   if(motion){
    var hero=document.querySelector('h1');
    if(hero&&hero!==lastHero){lastHero=hero;hero.style.willChange='transform';}
    if(hero&&y<900){var z=1+Math.min(y,700)/700*0.055;hero.style.transform='translateY('+(y*0.07)+'px) scale('+z+')';hero.style.transformOrigin='left center';}
    document.querySelectorAll('h2').forEach(function(h,i){var r=h.getBoundingClientRect();if(r.top>-80&&r.top<innerHeight)h.style.transform='translateY('+((r.top-innerHeight/2)*0.018*(i%2?1:-1))+'px)';});
   }
   var current='';
   document.querySelectorAll('h2').forEach(function(h){if(h.getBoundingClientRect().top<120)current=(h.textContent||'').trim().replace(/\s+/g,' ');});
   if(current&&y>520){sticky.textContent=current.slice(0,90);sticky.classList.add('vx-show');}
   else sticky.classList.remove('vx-show');
  });
 }
 addEventListener('scroll',onScroll,{passive:true});addEventListener('resize',onScroll);onScroll();
}
if(document.readyState==='loading')document.addEventListener('DOMContentLoaded',init);else init();
})();
