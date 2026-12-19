const MENU_ID = "tervon-check-link";

// Nothing here reads pages or sends anything: the toolbar button opens popup.html (manifest
// default_popup) and the menu item opens the same preview for the link. Sending is the popup's
// job, and only after the user presses a button there.
chrome.runtime.onInstalled.addListener(() => {
  chrome.contextMenus.create({ id: MENU_ID, title: "Check this link with TERVON", contexts: ["link"] });
});

chrome.contextMenus.onClicked.addListener(async (info) => {
  if (info.menuItemId !== MENU_ID || !info.linkUrl) return;
  await chrome.windows.create({
    url: `popup.html?link=${encodeURIComponent(info.linkUrl)}`,
    type: "popup",
    width: 420,
    height: 560,
  });
});

export {}; // a module, so tests can import it
