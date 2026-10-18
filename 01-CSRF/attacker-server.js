// ============================================================================
//  Attacker web server (the "malicious" site) for the CSRF demo.
//  Serves evil.html on http://localhost:4000 - a DIFFERENT ORIGIN from the
//  victim bank (http://localhost:3000).
//
//  When the victim (already logged in to the bank in the same browser) visits
//  this page, the hidden form auto-submits a money transfer to the bank. The
//  browser attaches the victim's bank session cookie automatically -> CSRF.
// ============================================================================

const express = require('express');
const path = require('path');
const app = express();
const PORT = 4000;

app.get('/', (req, res) => res.sendFile(path.join(__dirname, 'evil.html')));

app.listen(PORT, () => {
  console.log(`\n  Attacker site running:  http://localhost:${PORT}`);
  console.log('  Open it in the same browser where you are logged into the bank.\n');
});
