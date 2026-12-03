// Chrome only: an offscreen document opened by the background for one job,
// emptying the clipboard after a copied password's 30 s are up. The service
// worker has no DOM, so it cannot do this itself.
const t = document.getElementById("t") as HTMLTextAreaElement;
t.value = " ";
t.select();
document.execCommand("copy");
t.value = "";
