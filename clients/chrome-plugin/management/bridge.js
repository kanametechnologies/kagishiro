// Isolated, top-level content script on the management page. Only public request identifiers cross it.
(async()=>{
  // The package builder supplies the exact origin locally; no page data determines the destination.
  if(location.origin!==KG_MANAGEMENT_ORIGIN||window.top!==window||location.pathname!=='/manage/')return;
  window.addEventListener('message',async event=>{
    if(event.source!==window||event.origin!==location.origin||event.data?.type!=='kg-management-open'
      ||!/^[-_a-zA-Z0-9]{43}$/.test(event.data.request))return;
    const request=event.data.request;
    try {
      const response=await chrome.runtime.sendMessage({type:'kg-management-open',request});
      if(!response?.opened)throw Error('unavailable');
    }catch{window.postMessage({type:'kg-management-result',request,state:'refused'},location.origin);}
  });
  chrome.runtime.onMessage.addListener((message,sender,reply)=>{
    if(message?.type==='kg-management-result'&&/^[-_a-zA-Z0-9]{43}$/.test(message.request)
      &&['confirmed','refused','cancelled'].includes(message.state)){
      window.postMessage(message,location.origin);
      reply({delivered:true});
    }
  });
})();
