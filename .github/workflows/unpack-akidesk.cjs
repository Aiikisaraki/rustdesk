const fs = require('node:fs');
const path = require('node:path');
const { createHash } = require('node:crypto');
const { brotliDecompressSync } = require('node:zlib');
const binary = fs.readFileSync(process.argv[2]);
const destination = path.resolve(process.argv[3]);
const magic = Buffer.from('rustdesk');
let start = -1;
let entries;
while ((start = binary.indexOf(magic, start + 1)) >= 0) {
  let cursor = start + magic.length;
  const files = [];
  try {
    while (!binary.subarray(cursor, cursor + magic.length).equals(magic)) {
      const length = binary.readUInt32BE(cursor);
      if (length === 0 || length > 1024) throw Error('invalid path length');
      const name = binary.toString('utf8', cursor + 4, cursor + 4 + length);
      if (!name.startsWith('./') && !name.startsWith('.'+String.fromCharCode(92))) throw Error('invalid entry path');
      const output = path.resolve(destination, name);
      if (!output.startsWith(destination + path.sep)) throw Error('entry escapes output');
      cursor += 4 + length;
      const size = binary.readUInt32BE(cursor);
      const end = cursor + 4 + size;
      if (end + 32 > binary.length) throw Error('invalid data length');
      files.push({output, bytes: binary.subarray(cursor + 4, end), hash: binary.subarray(end, end + 32)});
      cursor = end + 32;
    }
    if (!files.some(file => path.basename(file.output).toLowerCase() === 'rustdesk.exe')) continue;
    entries = files;
    break;
  } catch (error) { if (files.length) console.error(files.length, error.message, cursor); }
}
if (!entries) throw Error('RustDesk payload not found');
for (const {output, bytes, hash} of entries) {
  const data = brotliDecompressSync(bytes);
  if (createHash('md5').update(data).digest('hex') !== hash.toString('ascii').toLowerCase()) throw Error('payload checksum mismatch');
  fs.mkdirSync(path.dirname(output), {recursive: true});
  fs.writeFileSync(output, data);
}


