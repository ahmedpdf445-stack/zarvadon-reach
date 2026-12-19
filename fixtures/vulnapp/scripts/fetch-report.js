// Ops helper: pulls a vendor report. Not part of the server entry graph.
const fetch = require('node-fetch');

fetch('https://example.com/report.json')
  .then((r) => r.json())
  .then((d) => console.log(d.length));
