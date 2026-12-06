// Each old device retains its own explicit comparison. A server reply may only confirm an existing intent.
const fields=['owner','deployment','vault','purpose','request','signing','recipient'];
export const sameBinding=(left,right)=>fields.every(k=>typeof left?.[k]==='string' && left[k]===right?.[k]);

function open(){
 return new Promise((resolve,reject)=>{
  const req=indexedDB.open('kagishiro-local-pair-approvals',1);
  req.onupgradeneeded=()=>req.result.createObjectStore('intents');
  req.onsuccess=()=>resolve(req.result);
  req.onerror=()=>reject(req.error);
 });
}
export async function intent(slot,binding=null,approval=null,create=false){
 const db=await open();
 try{
  return await new Promise((resolve,reject)=>{
   const tx=db.transaction('intents',binding?'readwrite':'readonly'), store=tx.objectStore('intents');
   const read=store.get(slot);
   let record=null, failure=null;
   read.onsuccess=()=>{
    record=read.result??null;
    if(!binding)return;
    if(!record){
     if(create){record={binding,approval:null};store.add(record,slot);}
     return;
    }
    if(!sameBinding(record.binding,binding) || record.approval && approval && record.approval!==approval){
     failure=Error('local-approval-mismatch');tx.abort();return;
    }
    if(approval && !record.approval){record={binding:record.binding,approval};store.put(record,slot);}
   };
   tx.oncomplete=()=>resolve(record);
   tx.onabort=()=>reject(failure||tx.error||Error('local-approval-unavailable'));
  });
 }finally{db.close();}
}
