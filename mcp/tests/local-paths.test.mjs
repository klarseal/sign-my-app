// 2026-12-02: every founder path was refused ("Invalid arguments ... allowed full
// local paths") because files had to sit in the --allow-root build folder, and
// sign_files answered "Request could not complete" because recording the refusal
// needed the private state folder, whose helper failed without SeSecurityPrivilege.
import test from 'node:test';
import assert from 'node:assert/strict';
import { PassThrough } from 'node:stream';
import { setTimeout as delay } from 'node:timers/promises';
import { execFileSync, spawnSync } from 'node:child_process';
import { existsSync, mkdirSync, mkdtempSync, readFileSync, rmSync, symlinkSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { homedir, tmpdir } from 'node:os';
import { fileURLToPath } from 'node:url';
import { meta } from './client.mjs';
import { startServer, signingStartFailure, stateUnavailableMessage } from '../server.mjs';
import { localPath, localFile, allowedPath, reasonOf, PathRefusal } from '../safety.mjs';
import { validateArguments } from '../tools.mjs';

const windows = process.platform === 'win32';
const founderPaths = [
  'G:\\My Drive\\Signing\\Revit 2025 IFC Paint\\Revit.IFC.Export.dll',
  'C:\\Signing\\Revit2025IFCPaint\\Revit.IFC.Export.dll',
  'C:\\Users\\luis\\Signing\\RevitIFCPaint\\Revit.IFC.Export.dll',
  'D:\\Archi\\Klarseal\\.signing-tmp\\Revit.IFC.Export.dll',
  'D:\\Archi\\Klarseal\\.signing-tmp\\RevitIFCExport.dll',
];
const configuredRoot = 'D:\\Archi\\Klarseal-signing-test\\dist';

function fixture(t) {
  const root = mkdtempSync(path.join(tmpdir(), 'klarseal-local-paths-'));
  t.after(() => { assert.equal(path.dirname(root), tmpdir()); assert.match(path.basename(root), /^klarseal-local-paths-/); rmSync(root, { recursive: true, force: true }); });
  const build = path.join(root, 'build'); mkdirSync(build);
  return { root, build };
}
const write = file => { mkdirSync(path.dirname(file), { recursive: true }); writeFileSync(file, 'MZ synthetic payload'); return file; };

test('each founder path spelling passes the path rule', () => {
  for (const file of founderPaths) assert.equal(localPath(file), file);
});

test('links, traversal, UNC, device, ADS, trailing dots and shell characters are still refused by spelling', () => {
  for (const file of ['\\\\server\\share\\Revit.IFC.Export.dll', '\\\\?\\C:\\Signing\\Revit.IFC.Export.dll', '\\\\.\\C:\\app.dll',
    'C:\\Signing\\..\\Windows\\app.dll', 'C:\\Signing\\app.dll:stream', 'C:\\Signing.\\app.dll', 'C:\\Signing \\app.dll',
    'Signing\\Revit.IFC.Export.dll', 'C:Signing\\app.dll', 'C:\\Sign$ing\\app.dll', 'C:\\Signing\\app;.dll', 'C:\\Signing\\a\u200bpp.dll']) {
    assert.throws(() => localPath(file), PathRefusal, file);
  }
});

test('founder path shapes outside the setup folder pass validation for one-time tools, not for folder-wide tools', t => {
  const { root, build } = fixture(t), roots = [build];
  const shapes = [
    write(path.join(root, 'My Drive', 'Signing', 'Revit 2025 IFC Paint', 'Revit.IFC.Export.dll')),
    write(path.join(root, 'Signing', 'Revit2025IFCPaint', 'Revit.IFC.Export.dll')),
    write(path.join(root, 'Users', 'luis', 'Signing', 'RevitIFCPaint', 'Revit.IFC.Export.dll')),
    write(path.join(root, 'Klarseal', '.signing-tmp', 'Revit.IFC.Export.dll')),
    write(path.join(root, 'Klarseal', '.signing-tmp', 'RevitIFCExport.dll')),
  ];
  assert.ok(shapes.every(file => file.startsWith(homedir())), 'the temp folder is inside the user profile, like the third founder path');
  for (const file of shapes) {
    const thumbprint = 'A'.repeat(40);
    assert.equal(validateArguments('verify_signature', { file }, roots).file, file);
    assert.deepEqual(validateArguments('prepare_signing', { files: [file], thumbprint }, roots).files, [file]);
    assert.deepEqual(validateArguments('sign_files', { files: [file], thumbprint }, roots).files, [file]);
    // With no build folder configured at all (the plugin default), one-time tools still work.
    assert.deepEqual(validateArguments('sign_files', { files: [file], thumbprint }, []).files, [file]);
    assert.throws(() => validateArguments('get_build_recipe', { files: [file], thumbprint }, roots), /build folder chosen during setup/);
  }
  assert.throws(() => validateArguments('find_built_files', { project_folder: path.join(root, 'Signing') }, roots), /build folder chosen during setup/);
  assert.equal(allowedPath(write(path.join(build, 'Revit.IFC.Export.dll')), roots), path.join(build, 'Revit.IFC.Export.dll'));
});

test('a link anywhere in the path is refused, with a fixed reason', { skip: !windows }, t => {
  const { root } = fixture(t);
  const real = path.join(root, 'real'); write(path.join(real, 'Revit.IFC.Export.dll'));
  const junction = path.join(root, 'junction'); symlinkSync(real, junction, 'junction');
  assert.throws(() => localFile(path.join(junction, 'Revit.IFC.Export.dll')), error => reasonOf(error) === 'Use local files without links or junctions.');
});

test('missing or unreadable paths give fixed reasons that never contain the path', t => {
  const { root } = fixture(t);
  const missing = path.join(root, 'SECRET-NAME', 'Revit.IFC.Export.dll');
  for (const action of [() => localFile(missing), () => validateArguments('sign_files', { files: [missing], thumbprint: 'A'.repeat(40) }, [])]) {
    assert.throws(action, error => {
      assert.equal(reasonOf(error), 'File or folder not found. Check the full path, including the drive letter.');
      assert.ok(!error.message.includes('SECRET-NAME'));
      return true;
    });
  }
  const folder = path.join(root, 'folder.dll'); mkdirSync(folder);
  assert.throws(() => validateArguments('verify_signature', { file: folder }, []), error => reasonOf(error) === 'Choose a built .exe, .dll or .msi file no larger than 1 GiB.');
});

test('an 8.3 short name cannot hide a character the spelled path would refuse', { skip: !windows }, t => {
  const { root } = fixture(t);
  const hidden = path.join(root, 'dollar$folder'); mkdirSync(hidden);
  const file = path.join(hidden, 'app.dll'); writeFileSync(file, 'x');
  const short = spawnSync('cmd.exe', ['/d', '/c', `for %I in ("${hidden}") do @echo %~sI`], { encoding: 'utf8', windowsHide: true }).stdout.trim();
  if (!short || short.includes('$') || !existsSync(short)) { t.skip('8.3 names are not generated on this volume'); return; }
  assert.throws(() => localFile(path.join(short, 'app.dll')), PathRefusal);
});

test('the real founder paths that exist on this computer pass validation (read-only)', { skip: !windows }, t => {
  const present = founderPaths.filter(file => existsSync(file));
  if (!present.length) { t.skip('none of the 2026-12-02 paths exist here'); return; }
  for (const file of present) {
    t.diagnostic(`validated ${file}`);
    assert.equal(validateArguments('verify_signature', { file }, [configuredRoot]).file, file);
    assert.deepEqual(validateArguments('sign_files', { files: [file], thumbprint: 'A'.repeat(40) }, [configuredRoot]).files, [file]);
  }
});

function server(t, overrides = {}) {
  const input = new PassThrough(), output = new PassThrough(), messages = [];
  output.on('data', b => messages.push(...b.toString().trim().split('\n').map(JSON.parse)));
  let helperCalls = 0;
  const instance = startServer({ input, output, options: { roots: [] }, helper: async () => { helperCalls++; return { failed: true, output: [] }; }, environment: {}, ...overrides });
  t.after(() => instance.shutdown());
  const call = async (id, name, args) => {
    input.write(JSON.stringify({ jsonrpc: '2.0', id, method: 'tools/call', params: { name, arguments: args, _meta: meta } }) + '\n');
    for (let i = 0; i < 200 && !messages.some(m => m.id === id); i++) await delay(10);
    return messages.find(m => m.id === id);
  };
  return { call, helperCalls: () => helperCalls };
}
const text = response => response.result?.content.map(c => c.text).join('\n') ?? '';

test('sign_files gives the refusal reason, not "Request could not complete", even when the audit log cannot be written', async t => {
  const { root } = fixture(t);
  const broken = () => { throw Object.assign(new Error('Private per-user signing state unavailable or overlaps output.'), { stateUnavailable: true }); };
  const trust = Object.fromEntries(['ready', 'has', 'remember', 'paused', 'pause', 'resume', 'forget', 'audit'].map(name => [name, broken]));
  const s = server(t, { trust });
  const missing = await s.call(1, 'sign_files', { files: [path.join(root, 'gone', 'Revit.IFC.Export.dll')], thumbprint: 'A'.repeat(40) });
  assert.equal(missing.error, undefined, JSON.stringify(missing));
  assert.equal(missing.result.isError, true);
  assert.match(text(missing), /^File or folder not found\. Check the full path, including the drive letter\. Nothing was signed\.$/);
  const unsafe = await s.call(2, 'sign_files', { files: ['\\\\server\\share\\Revit.IFC.Export.dll'], thumbprint: 'A'.repeat(40) });
  assert.match(text(unsafe), /full local drive path without links, traversal/);
  assert.equal(s.helperCalls(), 0);
});

test('sign_files explains an unavailable private state folder and never signs', async t => {
  const { root } = fixture(t);
  const file = write(path.join(root, 'Signing', 'Revit.IFC.Export.dll'));
  const broken = () => { throw Object.assign(new Error('Private per-user signing state unavailable or overlaps output.'), { stateUnavailable: true }); };
  const trust = Object.fromEntries(['ready', 'has', 'remember', 'paused', 'pause', 'resume', 'forget', 'audit'].map(name => [name, broken]));
  let signed = 0;
  const helper = async (_request, _options, _signal, callbacks) => {
    await callbacks.approval([{ File: file, SHA256: 'B'.repeat(64), Thumbprint: 'A'.repeat(40), Publisher: 'CN=Fixture', TimestampUrl: 'http://time.certum.pl', MachineStore: false, PlanHash: 'C'.repeat(64) }]);
    signed++; return { failed: false, output: [] };
  };
  const s = server(t, { trust, helper });
  const response = await s.call(1, 'sign_files', { files: [file], thumbprint: 'A'.repeat(40) });
  assert.equal(response.error, undefined, JSON.stringify(response));
  assert.equal(response.result.isError, true);
  assert.equal(text(response), stateUnavailableMessage);
  assert.equal(signed, 0);
});

test('start failures map to fixed text only', () => {
  assert.equal(signingStartFailure(Object.assign(new Error('x'), { stateUnavailable: true })), stateUnavailableMessage);
  assert.match(signingStartFailure(new Error('Another signing operation is active.')), /Wait for it to finish/);
  assert.equal(signingStartFailure(new Error('C:\\secret\\path ENOENT')), 'Signing could not start. Nothing was signed. Ask to try again when ready.');
  assert.match(signingStartFailure(new Error('C:\\secret\\path'), true), /^Signing could not complete\. Inspect the files/);
});

test('the private state folder helper sets its ACL without Set-Acl and works without elevation', { skip: !windows }, t => {
  const source = fileURLToPath(new URL('../state-directory.ps1', import.meta.url));
  const script = readFileSync(source, 'utf8');
  assert.doesNotMatch(script.replace(/^\s*#.*$/gm, ''), /Set-Acl/, 'Set-Acl writes the SACL and needs SeSecurityPrivilege');
  const { root } = fixture(t);
  const target = path.join(root, 'LocalAppData');
  // Same script, pointed at a temporary folder instead of the real known folder.
  const copy = path.join(root, 'state-directory.ps1');
  const original = "Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) 'Klarseal\\SignMyApp'";
  assert.ok(script.includes(original));
  writeFileSync(copy, script.replace(original, `Join-Path '${target}' 'Klarseal\\SignMyApp'`));
  const ps = 'C:\\Windows\\System32\\WindowsPowerShell\\v1.0\\powershell.exe';
  const run = () => execFileSync(ps, ['-NoProfile', '-NonInteractive', '-ExecutionPolicy', 'Bypass', '-File', copy], { encoding: 'utf8', windowsHide: true }).trim();
  const folder = path.join(target, 'Klarseal', 'SignMyApp');
  assert.equal(run(), folder, 'creates the folder');
  const sddl = () => execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', `(Get-Acl -LiteralPath '${folder}').Sddl`], { encoding: 'utf8', windowsHide: true }).trim();
  assert.match(sddl(), /D:PAI\(A;OICI;FA;;;SY\)\(A;OICI;FA;;;S-1-5-21-[0-9-]+\)$/);
  // Loosen it, then a second run on the existing folder must re-tighten it.
  execFileSync(ps, ['-NoProfile', '-NonInteractive', '-Command', `$a = Get-Acl -LiteralPath '${folder}'; $a.SetAccessRuleProtection($false, $true); [IO.Directory]::SetAccessControl('${folder}', $a)`], { windowsHide: true });
  assert.doesNotMatch(sddl(), /D:PAI/);
  assert.equal(run(), folder, 'an existing folder is accepted');
  assert.match(sddl(), /D:PAI\(A;OICI;FA;;;SY\)\(A;OICI;FA;;;S-1-5-21-[0-9-]+\)$/);
});
