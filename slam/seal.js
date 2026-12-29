/* PR0CESS_LIVE // SEAL
   Signs every live command so only someone who entered a real PIN can drive
   the overlays. The secret overlay key is never in this code:
     - decks get it from the database after a correct PIN (rpc ov_key)
     - overlays inside OBS get it from their own link (?k=...)
   v2: every message is ENCRYPTED (AES-256-GCM) as well as authenticated, so
   strangers on the public channel can't read screenshots, links or commands.
   Decks AND overlays ignore anything not sealed with the key. No key = nothing
   is sent and nothing is accepted. Messages older than 2 minutes or seen
   before are dropped.
   v3: a message only opens on the channel it was sent on, commands already
   used stay used after a page reload, and pages can tell WHY nothing is
   getting through (clock wrong / key doesn't match).                        */
(function(){
"use strict";
var WIN=120000;                       /* how old a message may be */
var keyHex="", keyP=null, macP=null, seen={}, q=Promise.resolve(), rq=Promise.resolve(), cbs=[], epoch=0;
var badFns=[];
var hasCrypto=!!(window.crypto&&crypto.subtle&&window.TextEncoder);

function urlKey(){
  var m=location.search.match(/[?&]k=([0-9a-f]{32,128})(?:&|$)/i);
  return m?m[1].toLowerCase():"";
}
function bytes(hex){
  var b=new Uint8Array(hex.length/2);
  for(var i=0;i<b.length;i++) b[i]=parseInt(hex.substr(i*2,2),16);
  return b;
}
function hexOf(buf){
  var a=new Uint8Array(buf), s="";
  for(var i=0;i<a.length;i++) s+=("0"+a[i].toString(16)).slice(-2);
  return s;
}
/* what the encryption is tied to: channel, event and time. Both ends must agree. */
function aad(ch,ev,t){ return new TextEncoder().encode("seal3|"+String(ch.topic||"")+"|"+ev+"|"+t); }
function b64e(buf){ var a=new Uint8Array(buf), s="", i; for(i=0;i<a.length;i+=8192) s+=String.fromCharCode.apply(null,a.subarray(i,i+8192)); return btoa(s); }
function b64d(t){ var s=atob(t), a=new Uint8Array(s.length), i; for(i=0;i<s.length;i++) a[i]=s.charCodeAt(i); return a; }
function nonce(){
  var a=new Uint8Array(12); crypto.getRandomValues(a); return hexOf(a);
}
function prune(){
  var now=Date.now(), k;
  for(k in seen){ if(now-seen[k]>WIN*2) delete seen[k]; }
}
/* commands already carried out, kept through a reload so they can't be replayed */
function bookOf(ch){ return "seal_seen|"+String(ch.topic||""); }
function loadBook(ch){
  var d={}, now=Date.now(), k;
  try{ d=JSON.parse(localStorage.getItem(bookOf(ch))||"{}")||{}; }catch(e){ d={}; }
  for(k in d) if(typeof d[k]==="number"&&now-d[k]<=WIN*2&&!seen[k]) seen[k]=d[k];
}
function saveBook(ch,n){
  var d={}, now=Date.now(), k;
  try{
    d=JSON.parse(localStorage.getItem(bookOf(ch))||"{}")||{};
    for(k in d) if(!(now-d[k]<=WIN*2)) delete d[k];
    d[n]=now; localStorage.setItem(bookOf(ch),JSON.stringify(d));
  }catch(e){}
}
function trouble(kind,drift){
  if(kind==="old"){ SEAL.bad.old++; SEAL.bad.oldAt=Date.now(); SEAL.bad.drift=drift; }
  else{ SEAL.bad.key++; SEAL.bad.keyAt=Date.now(); }
  badFns.forEach(function(f){ try{ f(kind); }catch(e){} });
}
function setKey(hex){
  hex=(hex||"").toLowerCase();
  if(!/^[0-9a-f]{32,128}$/.test(hex)||!hasCrypto){ return; }
  if(hex===keyHex&&keyP) return;          /* same key again: don't drop what's in flight */
  keyHex=hex;
  /* two separate keys from one secret: AES for v2, HMAC only for sendOld() */
  keyP=crypto.subtle.digest("SHA-256",new TextEncoder().encode("seal2-enc|"+hex))
    .then(function(h){ return crypto.subtle.importKey("raw",h,{name:"AES-GCM"},false,["encrypt","decrypt"]); });
  macP=crypto.subtle.importKey("raw",bytes(hex),{name:"HMAC",hash:"SHA-256"},false,["sign"]);
  var l=cbs.slice(); l.forEach(function(f){ try{ f(keyHex); }catch(e){} });
}

var URLK=urlKey();
var SEAL={
  /* true inside OBS when the link carries a key: unsigned = ignored */
  locked:!!URLK,
  V:3,                                    /* overlays say this in presence; decks warn when it's missing */
  oldOverlay:false,                       /* deck: an overlay in OBS is running an older page */
  /* real messages we couldn't use: too old (a clock is wrong) or not openable (another key) */
  bad:{old:0,key:0,oldAt:0,keyAt:0,drift:0}, okAt:0,
  onBad:function(fn){ badFns.push(fn); },
  /* reload only once the page is known to be reachable: a browser source that reloads
     into an error page never comes back by itself. tries = how often to look, 3s apart */
  reload:function(url,tries){
    var left=tries||1;
    return new Promise(function(done){
      (function look(){
        fetch(location.origin+location.pathname+"?up="+Date.now(),{cache:"no-store"}).then(function(r){ return r.ok; },function(){ return false; })
          .then(function(up){
            if(up){ if(url) location.replace(url); else location.reload(); done(true); return; }
            if(--left<=0){ done(false); return; }
            setTimeout(look,3000);
          });
      })();
    });
  },
  key:function(){ return keyHex; },
  /* deck "lock": forget the key, so nothing can be sent or read any more */
  clear:function(){ if(URLK) return; keyHex=""; keyP=null; macP=null; epoch++; },
  /* deck side: trade a correct PIN for the overlay key */
  fetchKey:function(sb,pin){
    if(!pin) return Promise.resolve(null);
    var ep=epoch;
    var p=sb.rpc("ov_key",{p_pin:pin}).then(function(r){
      if(r.error||!r.data||ep!==epoch) return null;
      setKey(String(r.data)); return keyHex;
    },function(){ return null; });
    q=q.then(function(){ return p; });   /* sends wait for the key */
    return p;
  },
  onKey:function(fn){ cbs.push(fn); if(keyHex) try{ fn(keyHex); }catch(e){} },
  /* build an OBS link with the key in it */
  link:function(base,hash){
    return base+(keyHex?("?k="+keyHex):"")+(hash||"");
  },
  send:function(ch,ev,payload){
    if(!ch) return;
    var j=JSON.stringify(payload===undefined?{}:payload);   /* snapshot now */
    q=q.then(function(){
      if(!keyP) return;                       /* never send anything in the clear */
      var t=Date.now(), iv=nonce();
      return keyP.then(function(k){
        return crypto.subtle.encrypt({name:"AES-GCM",iv:bytes(iv),additionalData:aad(ch,ev,t)},k,new TextEncoder().encode(j)); })
        .then(function(c){
          try{ ch.send({type:"broadcast",event:ev,payload:{_e:{t:t,n:iv,c:b64e(c)}}}); }catch(e){}
        })["catch"](function(){});
    });
  },
  /* ONLY to tell a pre-v2 bridge to reload itself: signed, readable, no secrets */
  sendOld:function(ch,ev,payload){
    if(!ch) return;
    q=q.then(function(){
      if(!macP) return;
      var t=Date.now(), n=nonce(), j=JSON.stringify(payload||{});
      return macP.then(function(k){ return crypto.subtle.sign("HMAC",k,new TextEncoder().encode(ev+"|"+t+"|"+n+"|"+j)); })
        .then(function(g){ try{ ch.send({type:"broadcast",event:ev,payload:{_s:{t:t,n:n,g:hexOf(g)},j:j}}); }catch(e){} })["catch"](function(){});
    });
  },
  on:function(ch,ev,fn){
    if(ev==="cmd") loadBook(ch);
    ch.on("broadcast",{event:ev},function(m){
      var e=m&&m.payload&&m.payload._e, kp=keyP;
      if(!e||!kp) return;                     /* unsealed, or we have no key: ignore */
      if(typeof e.t!=="number") return;
      var drift=Date.now()-e.t, old=Math.abs(drift)>WIN;
      if(typeof e.n!=="string"||!/^[0-9a-f]{24}$/.test(e.n)||typeof e.c!=="string"||e.c.length>400000) return;
      if(seen[e.n]) return;
      /* decrypt in parallel, but hand messages over in the order they arrived */
      var plain=kp.then(function(k){
        return crypto.subtle.decrypt({name:"AES-GCM",iv:bytes(e.n),additionalData:aad(ch,ev,e.t)},k,b64d(e.c)); })
        .then(function(b){ return JSON.parse(new TextDecoder().decode(b)); })["catch"](function(){ return undefined; });
      rq=rq.then(function(){ return plain; }).then(function(p){
        if(kp!==keyP||seen[e.n]) return;
        if(p===undefined){ trouble("key"); return; }
        if(old){ trouble("old",drift); return; }      /* ours, but too old to act on */
        seen[e.n]=SEAL.okAt=Date.now(); prune();
        if(ev==="cmd") saveBook(ch,e.n);
        try{ fn({payload:p}); }catch(x){ setTimeout(function(){ throw x; },0); }
      });
    });
  },
  /* decks: shout if an overlay in OBS has no key, or is still running an older page */
  watch:function(ch){
    ch.on("presence",{event:"sync"},function(){
      var st=ch.presenceState(), open=false, stale=false;
      Object.keys(st).forEach(function(k){ st[k].forEach(function(x){
        if((x.role==="overlay"||x.role==="bridge")&&x.locked===false) open=true;
        else if(x.role==="overlay"&&!(x.v>=SEAL.V)) stale=true;
      }); });
      SEAL.oldOverlay=stale;
      var b=document.getElementById("seal-warn");
      if((open||stale)&&!b){
        b=document.createElement("div"); b.id="seal-warn";
        b.style.cssText="position:fixed;left:0;right:0;bottom:0;z-index:99999;background:#ff2e4d;color:#000;"+
          "font:700 12px/1.4 system-ui,sans-serif;letter-spacing:.06em;text-align:center;padding:10px 14px";
        document.body.appendChild(b);
      }
      if(open) b.textContent="AN OVERLAY IN OBS HAS NO KEY, SO IT IGNORES THE DECK \u2014 copy its OBS link again and paste it into that browser source";
      else if(stale) b.textContent="THE OVERLAY IN OBS IS AN OLD VERSION AND CAN\u2019T HEAR THIS DECK \u2014 in OBS, right-click that browser source and choose Refresh";
      else if(b) b.parentNode.removeChild(b);
    });
  }
};
if(URLK) setKey(URLK);
window.SEAL=SEAL;
})();
