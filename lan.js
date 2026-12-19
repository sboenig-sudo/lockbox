'use strict';

/* Local peer transport. No signaling, STUN or TURN service is used. */
const LockboxLAN = (() => {
  const FORMAT='LOCKBOX-PAIR', VERSION=2, LIMIT=32*1024*1024, CHUNK=16384;
  const encoder=new TextEncoder(), decoder=new TextDecoder('utf-8',{fatal:true});
  const scopes=new Set(['both']);
  const pause=ms=>new Promise(resolve=>setTimeout(resolve,ms));
  function localAddress(address){
    if(/^[a-z0-9-]+\.local$/i.test(address))return true;
    if(/^(fc|fd)[0-9a-f]{2}:|^fe[89ab][0-9a-f]:|^::1$/i.test(address))return true;
    const octets=address.split('.').map(Number);
    if(octets.length!==4||octets.some(n=>!Number.isInteger(n)||n<0||n>255))return false;
    return octets[0]===10||octets[0]===127||
      (octets[0]===192&&octets[1]===168)||(octets[0]===172&&octets[1]>=16&&octets[1]<=31)||
      (octets[0]===169&&octets[1]===254);
  }
  function allowedCandidate(line){
    const value=line.trim().split(/\s+/);
    return value.length>=8&&value[6]==='typ'&&value[7]==='host'&&localAddress(value[4]);
  }
  function filterSdp(sdp){
    if(typeof sdp!=='string'||sdp.length>24000)throw Error('Ungültiger Verbindungscode.');
    const lines=sdp.split(/\r?\n/).filter(line=>!line.startsWith('a=candidate:')||allowedCandidate(line));
    const media=lines.filter(line=>line.startsWith('m='));
    if(media.length!==1||!media[0].startsWith('m=application ')||!lines.some(line=>line.startsWith('a=fingerprint:sha-256 ')))throw Error('Ungültige Geräteverbindung.');
    if(!lines.some(line=>line.startsWith('a=candidate:')))throw Error('Keine direkte lokale WLAN-Verbindung verfügbar.');
    return lines.join('\r\n').replace(/(?:\r\n)*$/,'\r\n');
  }
  function parsePair(text,type){
    if(typeof text!=='string'||text.length>30000)throw Error('Verbindungsdatei ungültig.');
    let obj;try{obj=JSON.parse(text);}catch{throw Error('Verbindungsdatei ungültig.');}
    if(obj?.format!==FORMAT||obj.version!==VERSION||obj.type!==type||!scopes.has(obj.scope)||
      typeof obj.id!=='string'||!/^[a-f0-9-]{36}$/i.test(obj.id)||typeof obj.sdp!=='string')throw Error('Verbindungsdatei passt nicht zu diesem Schritt.');
    const sdp=filterSdp(obj.sdp);
    if(sdp!==obj.sdp)throw Error('Nichtlokale oder ungültige Verbindungsdaten wurden abgewiesen.');
    return {format:FORMAT,version:VERSION,type,id:obj.id,scope:obj.scope,sdp};
  }
  async function authenticationKey(base,offer,answer){
    const salt=await crypto.subtle.digest('SHA-256',encoder.encode(JSON.stringify(['LOCKBOX-LAN-AUTH-v2',offer,answer])));
    return crypto.subtle.deriveKey({name:'PBKDF2',salt,iterations:600000,hash:'SHA-256'},base,{name:'HMAC',hash:'SHA-256',length:256},false,['sign','verify']);
  }
  const proofMessage=role=>encoder.encode('LOCKBOX-LAN-AUTH-v2/'+role);
  function hex(bytes){return Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');}
  function unhex(text){if(typeof text!=='string'||!/[a-f0-9]{64}/.test(text)||text.length!==64)throw Error('Ungültiger Gerätenachweis.');return Uint8Array.from(text.match(/../g),s=>parseInt(s,16));}
  class Peer {
    constructor(scope,callbacks,base){
      if(!scopes.has(scope))throw Error('Ungültiger Tresor.');
      if(typeof RTCPeerConnection!=='function')throw Error('Dieser Browser unterstützt keine WLAN-Direktverbindung.');
      this.scope=scope;this.cb=callbacks;this.base=base;this.pc=new RTCPeerConnection({iceServers:[],iceTransportPolicy:'all',iceCandidatePoolSize:0});
      this.closed=false;this.connected=false;this.confirmed=false;this.remoteConfirmed=false;this.sending=false;this.remoteReady=false;this.proofSent=false;this.proofReceived=null;this.verifying=false;
      this.localPrepared=false;this.remotePrepared=false;this.committing=false;this.localDone=false;this.remoteDone=false;this.finishReported=false;
      this.received=null;this.expected=0;this.bytes=0;this.authPromise=null;
      this.pc.onconnectionstatechange=()=>{
        if(this.closed)return;
        if(['failed','closed'].includes(this.pc.connectionState))this.fail(Error('Die lokale Verbindung wurde unterbrochen.'));
      };
      this.pc.ondatachannel=event=>{
        if(this.channel||event.channel.label!=='lockbox-v2'){event.channel.close();return;}
        this.attach(event.channel);
      };
      this.timeout=setTimeout(()=>this.fail(Error('Zeit für die Kopplung abgelaufen. Bitte erneut versuchen.')),240000);
    }
    emit(message){if(!this.closed)this.cb.status?.(message);}
    assertOpen(){if(this.closed)throw Error('Verbindung geschlossen.');}
    async gather(){
      const start=Date.now();
      while(this.pc.iceGatheringState!=='complete'){
        this.assertOpen();
        if(Date.now()-start>12000)throw Error('WLAN-Kopplung dauert zu lange.');
        await pause(100);
      }
      return filterSdp(this.pc.localDescription.sdp);
    }
    async offer(){
      this.role='offer';
      this.attach(this.pc.createDataChannel('lockbox-v2',{ordered:true}));
      await this.pc.setLocalDescription(await this.pc.createOffer());
      this.offerData={format:FORMAT,version:VERSION,type:'offer',id:crypto.randomUUID(),scope:this.scope,sdp:await this.gather()};
      return JSON.stringify(this.offerData);
    }
    async acceptOffer(text){
      this.role='answer';
      this.offerData=parsePair(text,'offer');
      if(this.offerData.scope!==this.scope)throw Error('Bitte auf beiden Geräten denselben Bereich wählen.');
      await this.pc.setRemoteDescription({type:'offer',sdp:this.offerData.sdp});
      await this.pc.setLocalDescription(await this.pc.createAnswer());
      this.answerData={format:FORMAT,version:VERSION,type:'answer',id:this.offerData.id,scope:this.scope,sdp:await this.gather()};
      this.setAuth();
      return JSON.stringify(this.answerData);
    }
    async acceptAnswer(text){
      this.answerData=parsePair(text,'answer');
      if(!this.offerData||this.answerData.id!==this.offerData.id||this.answerData.scope!==this.scope)throw Error('Antwort gehört nicht zu dieser Verbindung.');
      this.setAuth();
      await this.pc.setRemoteDescription({type:'answer',sdp:this.answerData.sdp});
    }
    setAuth(){
      if(this.authPromise)throw Error('Kopplung bereits eingerichtet.');
      this.authPromise=authenticationKey(this.base,this.offerData,this.answerData);
      this.authPromise.catch(e=>this.fail(e));
      this.authenticate();
    }
    authenticate(){
      if(this.closed||!this.connected||!this.authPromise||this.signing)return;
      this.signing=true;
      (async()=>{
        const key=await this.authPromise;
        const proof=await crypto.subtle.sign('HMAC',key,proofMessage(this.role));
        this.assertOpen();this.sendControl('proof',{value:hex(proof)});this.proofSent=true;
        this.verifyProof();
      })().catch(e=>this.fail(e));
    }
    verifyProof(){
      if(this.closed||!this.proofSent||!this.proofReceived||this.verifying)return;
      this.verifying=true;
      (async()=>{
        const key=await this.authPromise;
        const remoteRole=this.role==='offer'?'answer':'offer';
        const valid=await crypto.subtle.verify('HMAC',key,unhex(this.proofReceived),proofMessage(remoteRole));
        this.assertOpen();
        if(!valid)throw Error('Die Passwörter auf beiden Geräten stimmen nicht überein. Kein Datenabgleich.');
        this.confirmed=true;this.sendControl('ready');this.start();
      })().catch(e=>this.fail(e));
    }
    attach(channel){
      this.channel=channel;channel.binaryType='arraybuffer';
      channel.onopen=()=>{if(this.closed)return;this.connected=true;this.emit('Geräte werden geprüft …');this.authenticate();};
      channel.onclose=()=>{if(!this.closed&&!this.finishReported)this.fail(Error('Die Verbindung wurde geschlossen.'));};
      channel.onerror=()=>this.fail(Error('Fehler bei der lokalen Verbindung.'));
      channel.onmessage=event=>{try{this.message(event.data);}catch(e){this.fail(e);}};
    }
    sendControl(type,extra={}){this.assertOpen();if(this.channel?.readyState!=='open')throw Error('Geräte noch nicht verbunden.');this.channel.send(JSON.stringify({type,...extra}));}
    start(){
      if(this.closed||!this.confirmed||!this.remoteConfirmed||this.sending)return;
      this.sending=true;this.emit('Verschlüsselte Daten werden abgeglichen …');
      this.transfer().catch(e=>this.fail(e));
    }
    async transfer(){
      const payload=await this.cb.payload();
      const bytes=typeof payload==='string'?encoder.encode(payload):payload;
      if(!(bytes instanceof Uint8Array)||!bytes.length||bytes.length>LIMIT)throw Error('WLAN-Transferlimit: 32 MB verschlüsselte Daten. Bitte Sicherungsdatei verwenden.');
      this.sendControl('start',{length:bytes.length});
      try{
        for(let i=0;i<bytes.length;i+=CHUNK){
          this.assertOpen();
          while(this.channel.bufferedAmount>256*1024){this.assertOpen();await pause(25);}
          this.channel.send(bytes.slice(i,Math.min(i+CHUNK,bytes.length)));
        }
        this.sendControl('end');
      }finally{bytes.fill(0);}
    }
    message(data){
      this.assertOpen();
      if(typeof data==='string'){
        if(data.length>512)throw Error('Ungültige Steuerdaten.');
        const msg=JSON.parse(data);
        if(msg.type==='error'){this.fail(Error('Das andere Gerät hat den Abgleich abgebrochen.'),false);return;}
        if(msg.type==='proof'){if(this.proofReceived)throw Error('Doppelter Gerätenachweis.');unhex(msg.value);this.proofReceived=msg.value;this.verifyProof();return;}
        if(msg.type==='ready'){if(this.remoteConfirmed||!this.proofReceived)throw Error('Ungültige Gerätebestätigung.');this.remoteConfirmed=true;this.start();return;}
        if(!this.confirmed||!this.remoteConfirmed)throw Error('Daten ohne bestätigte Geräteverbindung abgewiesen.');
        if(msg.type==='start'){
          if(this.received||this.localPrepared||!Number.isSafeInteger(msg.length)||msg.length<1||msg.length>LIMIT)throw Error('Ungültige Datenmenge.');
          this.received=new Uint8Array(msg.length);this.expected=msg.length;this.bytes=0;return;
        }
        if(msg.type==='end'){
          if(!this.received||this.bytes!==this.expected||this.reading)throw Error('Unvollständige Übertragung.');
          this.reading=true;this.prepare().catch(e=>this.fail(e));return;
        }
        if(msg.type==='prepared'){
          if(this.remotePrepared)throw Error('Doppelte Übertragungsbestätigung.');
          this.remotePrepared=true;this.commitIfReady();return;
        }
        if(msg.type==='done'){
          if(!this.remotePrepared||this.remoteDone)throw Error('Ungültige Abschlussbestätigung.');
          this.remoteDone=true;this.finished();return;
        }
        throw Error('Unbekannte Steuerdaten.');
      }
      if(!(data instanceof ArrayBuffer)||!this.received||this.reading||!this.confirmed||!this.remoteConfirmed||data.byteLength>CHUNK||this.bytes+data.byteLength>this.expected)throw Error('Ungültiger Datenblock.');
      this.received.set(new Uint8Array(data),this.bytes);this.bytes+=data.byteLength;
    }
    async prepare(){
      const data=this.received;
      try{this.prepared=await this.cb.prepare(decoder.decode(data));}
      finally{data.fill(0);this.received=null;}
      this.assertOpen();this.localPrepared=true;this.sendControl('prepared');this.commitIfReady();
    }
    commitIfReady(){
      if(this.closed||this.committing||!this.localPrepared||!this.remotePrepared)return;
      this.committing=true;
      (async()=>{await this.cb.commit(this.prepared);this.prepared=null;this.localDone=true;this.sendControl('done');this.finished();})().catch(e=>this.fail(e));
    }
    finished(){
      if(this.localDone&&this.remoteDone&&!this.finishReported){
        this.finishReported=true;clearTimeout(this.timeout);this.emit('Datenabgleich auf beiden Geräten abgeschlossen.');this.cb.done?.();
      }
    }
    fail(error,inform=true){
      if(this.closed)return;
      if(inform&&this.channel?.readyState==='open'){try{this.sendControl('error');}catch{}}
      this.cb.error?.(error.message||'WLAN-Verbindung fehlgeschlagen.',this.localDone);this.close();
    }
    close(){
      if(this.closed)return;this.closed=true;clearTimeout(this.timeout);
      this.received?.fill(0);this.received=null;this.prepared=null;this.base=null;this.authPromise=null;this.proofReceived=null;
      try{this.channel?.close();}catch{}try{this.pc.close();}catch{}
    }
  }
  return {Peer,parsePair,authenticationKey,filterSdp};
})();
