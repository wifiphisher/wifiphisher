/*
 * Platform detection shared by index.html and login.html.
 *
 * The OAuth window is an HTML imitation of a desktop browser window, so it
 * only makes sense on desktop operating systems. Mobile browsers (including
 * iPadOS, which reports itself as a desktop "Macintosh") get the plain login
 * form instead.
 */

/* Returns the name of the operating system running the browser. */
function getOperatingSystem() {
  var userAgent = navigator.userAgent || "";
  var platform = navigator.platform || "";

  // iPadOS 13+ and iPads in desktop mode identify themselves as "MacIntel",
  // so the touch points are the only way to tell them apart from a Mac.
  var isIPadOrIPhone = /iPad|iPhone|iPod/.test(userAgent) ||
    (platform === "MacIntel" && (navigator.maxTouchPoints || 0) > 1);
  if (isIPadOrIPhone) {
    return "iOS";
  }
  if (/Windows Phone/i.test(userAgent)) {
    return "Windows Phone";
  }
  if (/Android/i.test(userAgent)) {
    return "Android";
  }
  if (/Win/i.test(platform) || /Windows/i.test(userAgent)) {
    return "Windows";
  }
  if (/Mac/i.test(platform) || /Macintosh/i.test(userAgent)) {
    return "macOS";
  }
  // Chrome OS also sends a "Linux" platform string, so check it first.
  if (/CrOS/.test(userAgent)) {
    return "Chrome OS";
  }
  if (/Linux/i.test(platform) || /Linux/i.test(userAgent)) {
    return "Linux";
  }
  if (/X11/i.test(platform)) {
    return "UNIX";
  }
  return "Unknown";
}

/* Returns true when the visitor's browser can show the imitated OAuth window. */
function supportsPopup() {
  var operatingSystem = getOperatingSystem();
  return operatingSystem === "Windows" || operatingSystem === "macOS";
}
