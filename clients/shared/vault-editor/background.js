const extension = globalThis.browser ?? chrome;
extension.action.onClicked.addListener(() => extension.runtime.openOptionsPage());
extension.runtime.onInstalled.addListener(({reason}) => {
  if (reason === 'install') return extension.runtime.openOptionsPage();
});
