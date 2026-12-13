// Private DevTools pipe for the dedicated acceptance profile. Forward network events to the recorder.
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
const [binary,...flags]=process.argv.slice(2);
const observedEvents=new Set(['Network.requestWillBeSent','Network.loadingFailed']);
if (process.env.KG_WREL04_TIMING==='1') {
  observedEvents.add('Network.responseReceived');
  observedEvents.add('Fetch.requestPaused');
}
const chrome=spawn(binary,flags,{stdio:['ignore','ignore','ignore','pipe','pipe'],windowsHide:true});
chrome.on('exit',code=>process.exit(code??1));
chrome.on('error',error=>{process.stderr.write(error.message+'\n');process.exit(1);});
const input=createInterface({input:process.stdin});
let buffer='',deadline;
chrome.stdio[4].setEncoding('utf8');
chrome.stdio[4].on('data',chunk=>{
  buffer+=chunk;
  let end;
  while ((end=buffer.indexOf('\0'))>=0) {
    const line=buffer.slice(0,end);
    buffer=buffer.slice(end+1);
    if (!line) continue;
    const packet=JSON.parse(line);
    if (packet.id) clearTimeout(deadline);
    if (packet.id || observedEvents.has(packet.method)) {
      process.stdout.write(line+'\n');
    }
  }
});
input.on('line',line=>{
  deadline=setTimeout(()=>chrome.kill(),30000);
  chrome.stdio[3].write(line+'\0');
});
input.on('close',()=>chrome.kill());
