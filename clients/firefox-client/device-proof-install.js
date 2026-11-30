// Firefox opens its own options tab after a fresh lab installation.
browser.runtime.onInstalled.addListener(({ reason }) => {
  if (reason === "install") {
    return browser.runtime.openOptionsPage();
  }
});
