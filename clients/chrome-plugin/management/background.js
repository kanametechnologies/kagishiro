importScripts('open-devices.js','management-origin.js');
chrome.runtime.onMessage.addListener((message,sender,reply)=>{
  if(message?.type!=='kg-management-open')return;
  if(sender.id!==chrome.runtime.id||sender.frameId!==0||!sender.tab?.id||
    sender.url!==KG_MANAGEMENT_ORIGIN+'/manage/'||!/^[-_a-zA-Z0-9]{43}$/.test(message.request)){
    reply({opened:false});return;
  }
  chrome.tabs.create({openerTabId:sender.tab.id,url:chrome.runtime.getURL('approve-management.html#'+message.request)})
    .then(()=>reply({opened:true}),()=>reply({opened:false}));
  return true;
});
