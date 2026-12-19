'use strict';

const LockboxQR = (() => {
  const PREFIX='LBQR2', MAX_TEXT=30000, PART=650, MAX_PARTS=80;
  const encoder=new TextEncoder(), decoder=new TextDecoder('utf-8',{fatal:true});
  async function transform(bytes,stream,limit){
    const reader=new Blob([bytes]).stream().pipeThrough(stream).getReader();
    const parts=[];let size=0;
    try{
      for(;;){
        const {done,value}=await reader.read();
        if(done)break;
        size+=value.length;
        if(size>limit)throw Error('QR-Verbindungsdaten zu groß.');
        parts.push(value);
      }
    }finally{await reader.cancel().catch(()=>{});reader.releaseLock();}
    const out=new Uint8Array(size);let offset=0;
    for(const part of parts){out.set(part,offset);offset+=part.length;}
    return out;
  }
  async function encode(text){
    let bytes=encoder.encode(text),mode='r';
    if(bytes.length>MAX_TEXT)throw Error('QR-Verbindungsdaten zu groß.');
    if(typeof CompressionStream==='function'&&typeof DecompressionStream==='function'){
      const packed=await transform(bytes,new CompressionStream('deflate'),MAX_TEXT+1024);
      if(packed.length<bytes.length){bytes=packed;mode='z';}
    }
    const data=btoa(String.fromCharCode(...bytes)).replace(/\+/g,'-').replace(/\//g,'_').replace(/=+$/,'');
    const count=Math.ceil(data.length/PART),id=crypto.randomUUID().replace(/-/g,'');
    if(count<1||count>MAX_PARTS)throw Error('QR-Verbindungsdaten zu groß.');
    return Array.from({length:count},(_,i)=>[PREFIX,id,mode,i,count,data.slice(i*PART,(i+1)*PART)].join(':'));
  }
  class Collector {
    async add(text){
      if(typeof text!=='string'||text.length>PART+80)return null;
      const m=/^LBQR2:([a-f0-9]{32}):([rz]):(\d{1,2}):(\d{1,2}):([A-Za-z0-9_-]+)$/.exec(text);
      if(!m)return null;
      const [,id,mode,i,c,part]=m,index=Number(i),count=Number(c);
      if(count<1||count>MAX_PARTS||index<0||index>=count||part.length>PART)return null;
      if(this.id!==id){this.id=id;this.mode=mode;this.count=count;this.parts=new Map();}
      if(this.mode!==mode||this.count!==count)return null;
      if(this.parts.has(index)&&this.parts.get(index)!==part){this.id=null;return null;}
      this.parts.set(index,part);
      if(this.parts.size!==count)return null;
      const data=Array.from({length:count},(_,n)=>this.parts.get(n)).join('');
      this.id=null;this.parts.clear();
      let bytes=Uint8Array.from(atob(data.replace(/-/g,'+').replace(/_/g,'/')),c=>c.charCodeAt(0));
      if(mode==='z')bytes=await transform(bytes,new DecompressionStream('deflate'),MAX_TEXT);
      if(bytes.length>MAX_TEXT)throw Error('QR-Verbindungsdaten zu groß.');
      return decoder.decode(bytes);
    }
  }
  function draw(canvas,text){
    const qr=qrcode(0,'M');qr.addData(text,'Byte');qr.make();
    const n=qr.getModuleCount(),scale=Math.floor(768/(n+8)),size=(n+8)*scale;
    canvas.width=size;canvas.height=size;
    const ctx=canvas.getContext('2d');ctx.fillStyle='#fff';ctx.fillRect(0,0,size,size);
    ctx.fillStyle='#111';
    for(let y=0;y<n;y++)for(let x=0;x<n;x++)if(qr.isDark(y,x))ctx.fillRect((x+4)*scale,(y+4)*scale,scale,scale);
  }
  class Scanner{
    constructor(video,onCode,onError){
      this.video=video;this.onCode=onCode;this.onError=onError;this.collector=new Collector();
      this.canvas=document.createElement('canvas');this.ctx=this.canvas.getContext('2d',{willReadFrequently:true});this.stopped=false;
    }
    async start(){
      try{
        const stream=await navigator.mediaDevices.getUserMedia({video:{facingMode:{ideal:'environment'},width:{ideal:1280},height:{ideal:720}},audio:false});
        if(this.stopped){stream.getTracks().forEach(t=>t.stop());return;}
        this.stream=stream;this.video.srcObject=stream;await this.video.play();
        if(!this.stopped)this.scan();
      }catch(e){if(!this.stopped){this.stop();this.onError(e);}}
    }
    async scan(){
      if(this.stopped)return;
      try{
        if(!document.hidden&&this.video.readyState>=2&&this.video.videoWidth){
          const ratio=Math.min(1,1280/Math.max(this.video.videoWidth,this.video.videoHeight));
          const w=Math.round(this.video.videoWidth*ratio),h=Math.round(this.video.videoHeight*ratio);
          if(this.canvas.width!==w||this.canvas.height!==h){this.canvas.width=w;this.canvas.height=h;}
          this.ctx.drawImage(this.video,0,0,w,h);
          const result=jsQR(this.ctx.getImageData(0,0,w,h).data,w,h,{inversionAttempts:'dontInvert'});
          if(result){const text=await this.collector.add(result.data);if(text&&!this.stopped)await this.onCode(text);}
        }
      }catch(e){if(!this.stopped){this.stop();this.onError(e);}}
      if(!this.stopped)this.timer=setTimeout(()=>this.scan(),150);
    }
    stop(){
      this.stopped=true;clearTimeout(this.timer);
      this.stream?.getTracks().forEach(t=>t.stop());this.video.pause();this.video.srcObject=null;
      this.canvas.width=0;this.canvas.height=0;
    }
  }
  return {encode,Collector,draw,Scanner};
})();
