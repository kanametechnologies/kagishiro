const runtime = (globalThis.browser ?? chrome).runtime;
const state = document.getElementById("gate");

async function gate(action, phrase) {
  let result;
  try {
    result = await runtime.sendMessage({ action, phrase });
    if (typeof result?.allowed !== "boolean" || result.action !== action || !result.instance) {
      throw new Error("Missing background acknowledgement");
    }
  } catch (error) {
    result = { action, allowed: false, error: error.message };
  }
  state.textContent = JSON.stringify(result);
  return result;
}

export const permit = () => gate("permit");

export function observe(receiver) {
  document.getElementById("unlock").onclick = () => {
    const input = document.getElementById("phrase");
    const phrase = input.value;
    input.value = "";
    return gate("unlock", phrase);
  };
  document.getElementById("lock").onclick = () => gate("lock");
  document.getElementById("inspect").onclick = () => {
    const channel = new MessageChannel();
    channel.port1.onmessage = ({data}) => {
      document.getElementById("snapshot").textContent = JSON.stringify(data);
      channel.port1.close();
    };
    receiver.postMessage({ inspect: true }, [channel.port2]);
  };
}
