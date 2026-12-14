// Streamlit transports actions through its session channel, including in srcdoc.
window.workspaceCall = payload => new Promise(resolve=>{
 const id=Array.from(crypto.getRandomValues(new Uint32Array(4))).join('-');
 function receive(event){
  if(event.source!==parent||event.data?.id!==id)return;
  removeEventListener('message',receive);
  resolve(event.data);
 }
 addEventListener('message',receive);
 parent.postMessage({channel:'workspace',id,payload},'*');
});
