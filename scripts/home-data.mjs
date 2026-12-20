// These two self-contained functions also execute inside the shell-free runtime image.
// Their stdout/stdin is piped directly to encryption/restore, never to application logs.
export async function streamData(root) {
  const fs = await import('node:fs');
  const { join } = await import('node:path');
  const { createHash } = await import('node:crypto');
  const { once } = await import('node:events');
  const send = async record => { if (!process.stdout.write(JSON.stringify(record) + '\n')) await once(process.stdout, 'drain'); };
  await send({ type: 'archive', format: 'mcp-ssh-data', version: 1 });
  let files = 0;
  const walk = async relative => {
    for (const name of fs.readdirSync(join(root, relative)).sort()) {
      const path = relative ? relative + '/' + name : name;
      const stat = fs.lstatSync(join(root, path));
      if (stat.isSymbolicLink()) throw new Error('Backup refuses symbolic links: ' + path);
      if (stat.isDirectory()) { await send({ type: 'directory', path }); await walk(path); }
      else if (stat.isFile()) {
        await send({ type: 'file', path, size: stat.size, mode: stat.mode & 0o777 });
        const hash = createHash('sha256'); let size = 0;
        for await (const chunk of fs.createReadStream(join(root, path), { highWaterMark: 64 * 1024 })) { hash.update(chunk); size += chunk.length; await send({ type: 'chunk', data: chunk.toString('base64') }); }
        if (size !== stat.size || fs.statSync(join(root, path)).mtimeMs !== stat.mtimeMs) throw new Error('Data changed while backing up: ' + path);
        await send({ type: 'end', size, sha256: hash.digest('hex') }); files++;
      } else throw new Error('Unsupported backup file: ' + path);
    }
  };
  await walk(''); await send({ type: 'complete', files });
}

/** Restore only into an empty, dedicated data directory. Reject paths and corrupt streams. */
export async function restoreData(root) {
  const fs = await import('node:fs');
  const { resolve, sep } = await import('node:path');
  const { createHash } = await import('node:crypto');
  const { createInterface } = await import('node:readline');
  fs.mkdirSync(root, { recursive: true, mode: 0o700 }); root = resolve(root);
  if (fs.readdirSync(root).some(name => name !== 'lost+found')) throw new Error('Restore requires an empty data directory; existing data is never overwritten');
  const target = value => {
    if (typeof value !== 'string' || !value || /[\\:\x00]/.test(value) || value.startsWith('/') || value.split('/').some(p => !p || p === '.' || p === '..')) throw new Error('Unsafe archive path');
    const path = resolve(root, value); if (!path.startsWith(root + sep)) throw new Error('Unsafe archive path'); return path;
  };
  let fd, hash, size = 0, expected = 0, files = 0, header = false, complete = false;
  try {
    for await (const line of createInterface({ input: process.stdin, crlfDelay: Infinity })) {
      if (!line || line.length > 100000) throw new Error('Invalid backup record');
      const record = JSON.parse(line);
      if (complete) throw new Error('Unexpected trailing backup data');
      if (!header) { if (record.type !== 'archive' || record.format !== 'mcp-ssh-data' || record.version !== 1) throw new Error('Unsupported backup format'); header = true; continue; }
      if (record.type === 'directory' && fd === undefined) fs.mkdirSync(target(record.path), { mode: 0o700 });
      else if (record.type === 'file' && fd === undefined) {
        if (!Number.isSafeInteger(record.size) || record.size < 0) throw new Error('Invalid file size');
        fd = fs.openSync(target(record.path), 'wx', (record.mode & 0o100) ? 0o700 : 0o600); hash = createHash('sha256'); size = 0; expected = record.size;
      } else if (record.type === 'chunk' && fd !== undefined) {
        if (typeof record.data !== 'string' || !/^[A-Za-z0-9+/]*={0,2}$/.test(record.data)) throw new Error('Invalid file chunk');
        const data = Buffer.from(record.data, 'base64'); size += data.length;
        if (size > expected) throw new Error('Invalid file length');
        hash.update(data); let offset = 0; while (offset < data.length) offset += fs.writeSync(fd, data, offset);
      } else if (record.type === 'end' && fd !== undefined) {
        if (size !== expected || record.size !== size || record.sha256 !== hash.digest('hex')) throw new Error('Backup checksum mismatch');
        fs.fsyncSync(fd); fs.closeSync(fd); fd = undefined; files++;
      } else if (record.type === 'complete' && fd === undefined && record.files === files) complete = true;
      else throw new Error('Invalid backup record order');
    }
    if (!header || !complete || fd !== undefined) throw new Error('Incomplete backup');
  } finally { if (fd !== undefined) fs.closeSync(fd); }
}
