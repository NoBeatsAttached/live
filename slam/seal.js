/* PR0CESS_LIVE // SEAL
   Signs every live command so only someone who entered a real PIN can drive
   the overlays. The secret overlay key is never in this code:
     - decks get it from the database after a correct PIN (rpc ov_key)
     - overlays inside OBS get it from their own link (?k=...)
   v2: every message is ENCRYPTED (AES-256-GCM) as well as authenticated, so
   strangers on the public channel can't read screenshots, links or commands.
   Decks AND overlays ignore anything not sealed with the key. No key = nothing
   is sent and nothing is accepted. Messages older than 2 minutes or seen
   before are dropped.                                                       */
(function(){
"use strict";
var WIN=120000;                       /* how old a message may be */
var keyHex="", keyP=null, macP=null, seen={}, q=Promise.resolve(), rq=Promise.resolve(), cbs=[], epoch=0;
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
function aad(ev,t){ return new TextEncoder().encode("seal2|"+ev+"|"+t); }
function b64e(buf){ var a=new Uint8Array(buf), s="", i; for(i=0;i<a.length;i+=8192) s+=String.fromCharCode.apply(null,a.subarray(i,i+8192)); return btoa(s); }
function b64d(t){ var s=atob(t), a=new Uint8Array(s.length), i; for(i=0;i<s.length;i++) a[i]=s.charCodeAt(i); return a; }
function nonce(){
  var a=new Uint8Array(12); crypto.getRandomValues(a); return hexOf(a);
}
function prune(){
  var now=Date.now(), k;
  for(k in seen){ if(now-seen[k]>WIN*2) delete seen[k]; }
}
function setKey(hex){
  hex=(hex||"").toLowerCase();
  if(!/^[0-9a-f]{32,128}$/.test(hex)||!hasCrypto){ return; }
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
        return crypto.subtle.encrypt({name:"AES-GCM",iv:bytes(iv),additionalData:aad(ev,t)},k,new TextEncoder().encode(j)); })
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
    ch.on("broadcast",{event:ev},function(m){
      var e=m&&m.payload&&m.payload._e, kp=keyP;
      if(!e||!kp) return;                     /* unsealed, or we have no key: ignore */
      if(typeof e.t!=="number"||Math.abs(Date.now()-e.t)>WIN) return;
      if(typeof e.n!=="string"||!/^[0-9a-f]{24}$/.test(e.n)||typeof e.c!=="string"||e.c.length>400000) return;
      if(seen[e.n]) return;
      /* decrypt in parallel, but hand messages over in the order they arrived */
      var plain=kp.then(function(k){
        return crypto.subtle.decrypt({name:"AES-GCM",iv:bytes(e.n),additionalData:aad(ev,e.t)},k,b64d(e.c)); })
        .then(function(b){ return JSON.parse(new TextDecoder().decode(b)); })["catch"](function(){ return undefined; });
      rq=rq.then(function(){ return plain; }).then(function(p){
        if(p===undefined||kp!==keyP||seen[e.n]) return;
        seen[e.n]=Date.now(); prune();
        try{ fn({payload:p}); }catch(x){ setTimeout(function(){ throw x; },0); }
      });
    });
  },
  /* decks: shout if an overlay in OBS is still running the old, unlocked link */
  watch:function(ch){
    ch.on("presence",{event:"sync"},function(){
      var st=ch.presenceState(), open=false;
      Object.keys(st).forEach(function(k){ st[k].forEach(function(x){
        if((x.role==="overlay"||x.role==="bridge")&&x.locked===false) open=true;
      }); });
      var b=document.getElementById("seal-warn");
      if(open&&!b){
        b=document.createElement("div"); b.id="seal-warn";
        b.style.cssText="position:fixed;left:0;right:0;bottom:0;z-index:99999;background:#ff2e4d;color:#000;"+
          "font:700 12px/1.4 system-ui,sans-serif;letter-spacing:.06em;text-align:center;padding:10px 14px";
        b.textContent="AN OVERLAY IN OBS HAS NO KEY, SO IT IGNORES THE DECK \u2014 copy its OBS link again and paste it into that browser source";
        document.body.appendChild(b);
      }else if(!open&&b){ b.parentNode.removeChild(b); }
    });
  }
};
if(URLK) setKey(URLK);
window.SEAL=SEAL;
})();
