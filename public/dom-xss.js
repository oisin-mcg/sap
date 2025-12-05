// DOM based XSS reads from URL and injects directly as HTML
const params = new URLSearchParams(window.location.search);
const msg = params.get('msg');

if (msg) {
  // this is insecure as we are directly assigning unsanitised data to innerHTML
  const target = document.getElementById('dom-msg');
  if (target) {
    target.innerHTML = msg;
  }
}
