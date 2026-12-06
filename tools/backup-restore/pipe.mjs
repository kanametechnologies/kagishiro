// Chrome restricts loading a local extension to the private DevTools pipe.
import {spawn} from 'node:child_process';
import {createInterface} from 'node:readline';
const [binary,...args]=process.argv.slice(2);
const chrome=spawn(binary,args,{stdio:['ignore','ignore','ignore','pipe','pipe'],windowsHide:true});
chrome.on('exit',code=>process.exit(code??1));
let buffer='';
let deadline;
chrome.stdio[4].setEncoding('utf8');
chrome.stdio[4].on('data',chunk=>{
  buffer+=chunk;
  for (let n;(n=buffer.indexOf('\0'))>=0;) {
    const line=buffer.slice(0,n);buffer=buffer.slice(n+1);
    if(line && JSON.parse(line).id) {clearTimeout(deadline);process.stdout.write(line+'\n');}
  }
});
const input=createInterface({input:process.stdin});
input.on('line',line=>{
  const request=JSON.parse(line);
  deadline=setTimeout(()=>{
    process.stderr.write('Local Chrome timeout: '+request.method+'\n');
    chrome.kill();
  },25000);
  chrome.stdio[3].write(line+'\0');
});
input.on('close',()=>chrome.kill());
