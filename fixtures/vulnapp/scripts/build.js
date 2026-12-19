// Release packaging script. Runs on a maintainer machine, never on the server.
const tar = require('tar');
const argv = require('minimist')(process.argv.slice(2));

tar.c({ gzip: true, file: argv.out || 'release.tgz' }, ['src', 'package.json'])
  .then(() => console.log('packed'));
