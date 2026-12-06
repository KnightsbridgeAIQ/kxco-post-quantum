#!/usr/bin/env node
// Check part of the coding conventions in CONTRIBUTING.md, with no dependencies.
//
// It enforces the ESM-only rule, bans var declarations and tab indentation,
// and requires a final newline in the .js and .mjs files under the
// directories listed in DIRS:
//   - no module.exports, no exports.x = or exports[...] =, no
//     Object.defineProperty(exports, ...), no require() call
//   - no var declarations
//   - no tab indentation
//   - a final newline
// and package.json must declare "type": "module". Line endings are left to git,
// which converts them on checkout. The other conventions in CONTRIBUTING.md
// (arrow functions, classes, side effects, dependencies) are left to review.
//
// Comments and string contents are blanked before the code rules run, so a
// comment or a string that mentions require( or var is not a finding. Regular
// expression literals are not parsed. One that contains a quote hides the rest
// of its line; one that contains a backtick or /* hides code after it until the
// next backtick or */. None does today, as the clean tree check shows.
//
// src/fips/vendor/ is a copy of @noble code that keeps upstream style, and
// scripts/vendor-fips.mjs --check holds it to the pinned versions instead. This
// file is not scanned, because its rules and samples quote what they refuse;
// --selftest covers it.
//
//   node scripts/check-style.mjs              check the tree, exit 1 on a finding
//   node scripts/check-style.mjs --selftest   prove every rule refuses a bad file
//
// CI runs both, so a rule that stopped finding anything would fail the build
// rather than pass quietly. The tree check also fails if src/ or test/ is
// missing or fewer than MIN_FILES files were read, so it cannot pass by
// checking nothing.

import { readFileSync, readdirSync, mkdtempSync, writeFileSync, rmSync, existsSync } from 'node:fs'
import { join, relative, resolve, dirname, sep } from 'node:path'
import { tmpdir } from 'node:os'
import { fileURLToPath } from 'node:url'

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
const DIRS = ['src', 'test', 'scripts', 'conformance', 'fuzz', 'bench', 'audit', 'examples']
const REQUIRED = ['src', 'test']
const MIN_FILES = 20
const SKIP = [join('src', 'fips', 'vendor'), 'node_modules', 'results']
const SELF = join('scripts', 'check-style.mjs')

// Replace comments with spaces and string contents with spaces, keeping the
// quotes and every newline, so line numbers still match the file. A ' or "
// string ends at its closing quote or at the end of the line; a template
// literal may span lines.
const blank = (text) => {
  let out = ''
  let state = 'code'
  let quote = ''
  for (let i = 0; i < text.length; i++) {
    const c = text[i]
    const next = text[i + 1]
    if (state === 'code') {
      if (c === '/' && next === '/') { state = 'line'; out += '  '; i++; continue }
      if (c === '/' && next === '*') { state = 'block'; out += '  '; i++; continue }
      if (c === "'" || c === '"' || c === '`') { state = 'string'; quote = c; out += c; continue }
      out += c
    } else if (state === 'line') {
      if (c === '\n') { state = 'code'; out += c } else out += ' '
    } else if (state === 'block') {
      if (c === '*' && next === '/') { state = 'code'; out += '  '; i++; continue }
      out += c === '\n' ? c : ' '
    } else {
      if (c === '\\') { out += next === '\n' ? ' \n' : '  '; i++; continue }
      if (c === quote) { state = 'code'; out += c; continue }
      if (c === '\n') { out += c; if (quote !== '`') state = 'code'; continue }
      out += ' '
    }
  }
  return out
}

const RULES = [
  { name: 'CommonJS export', code: true, test: (line) => /\bmodule\s*\.\s*exports\b|(^|[^.\w$])exports\s*(\.\s*[\w$]+|\[[^\]]*\])\s*=|\bObject\s*\.\s*defineProperty\s*\(\s*exports\b/.test(line) },
  { name: 'require() call', code: true, test: (line) => /(^|[^.\w$])require\s*\(/.test(line) },
  { name: 'var declaration', code: true, test: (line) => /(^|[^.\w$])var\s+[\w$[{]/.test(line) },
  { name: 'tab indentation', code: false, test: (line) => /^\t/.test(line) },
]

export const checkText = (file, text) => {
  const findings = []
  const lf = text.replace(/\r\n/g, '\n')
  if (lf.length > 0 && !lf.endsWith('\n')) findings.push(`${file}: no final newline`)
  const raw = lf.split('\n')
  const code = blank(lf).split('\n')
  for (const rule of RULES) {
    const lines = rule.code ? code : raw
    lines.forEach((line, i) => {
      if (rule.test(line)) findings.push(`${file}:${i + 1}: ${rule.name}`)
    })
  }
  return findings
}

const listFiles = (dir) => {
  const entries = readdirSync(join(ROOT, dir), { recursive: true, withFileTypes: true })
  return entries
    .filter((e) => e.isFile() && /\.(m?js)$/.test(e.name))
    .map((e) => relative(ROOT, join(e.parentPath ?? e.path, e.name)))
    .filter((f) => f !== SELF)
    .filter((f) => !SKIP.some((s) => f === s || f.startsWith(s + sep) || f.split(sep).includes(s)))
}

const checkTree = () => {
  const findings = []
  const pkg = JSON.parse(readFileSync(join(ROOT, 'package.json'), 'utf8'))
  if (pkg.type !== 'module') findings.push('package.json: "type" is not "module"')
  for (const d of REQUIRED) if (!existsSync(join(ROOT, d))) findings.push(`${d}/: missing, so nothing would be checked there`)
  const files = DIRS.filter((d) => existsSync(join(ROOT, d))).flatMap(listFiles)
  if (files.length < MIN_FILES) findings.push(`only ${files.length} files read, fewer than ${MIN_FILES}: the scan is not covering the tree`)
  for (const f of files) findings.push(...checkText(f.split(sep).join('/'), readFileSync(join(ROOT, f), 'utf8')))
  return { files: files.length, findings }
}

// Each sample must be refused by the rule named beside it, and the clean
// sample must pass, or the checker itself is broken.
const selftest = () => {
  const samples = [
    ['CommonJS export', 'module.exports = {}\n'],
    ['CommonJS export', 'exports.sign = () => {}\n'],
    ['CommonJS export', "exports['sign'] = () => {}\n"],
    ['CommonJS export', "Object.defineProperty(exports, 'a', { value: 1 })\n"],
    ['require() call', "const fs = require('node:fs')\n"],
    ['var declaration', 'var x = 1\n'],
    ['var declaration', 'export var x = 1\n'],
    ['var declaration', 'if (a) var x = 1\n'],
    ['var declaration', 'for (var i = 0; i < 2; i++) {}\n'],
    ['var declaration', "const g = 'dist/*'\nvar x = 1\n/* c */\n"],
    ['var declaration', 'const t = `a\nb`\nvar x = 1\n'],
    ['tab indentation', 'if (a) {\n\tb()\n}\n'],
    ['no final newline', 'const a = 1'],
  ]
  const clean = [
    '// require( and var x in a comment are fine',
    '/* module.exports = {} in a block comment is fine */',
    "const s = 'var x = require(\"y\") /* not a comment'",
    'const t = `exports.a = 1`',
    'const variance = 1',
    'export const x = { requireNative: true, exports: 1 }',
    'const url = "https://example.org/a" // var y',
    '',
  ].join('\n')
  const dir = mkdtempSync(join(tmpdir(), 'check-style-'))
  const failures = []
  try {
    samples.forEach(([rule, text], i) => {
      const file = join(dir, `bad-${i}.mjs`)
      writeFileSync(file, text)
      const found = checkText(file, readFileSync(file, 'utf8'))
      if (!found.some((f) => f.endsWith(rule))) failures.push(`sample ${i} was not refused for: ${rule}`)
    })
    const file = join(dir, 'clean.mjs')
    writeFileSync(file, clean)
    const found = checkText(file, readFileSync(file, 'utf8'))
    if (found.length) failures.push(`clean sample was refused: ${found.join('; ')}`)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
  return { samples: samples.length, failures }
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  if (process.argv.includes('--selftest')) {
    const { samples, failures } = selftest()
    for (const f of failures) console.error(`FAIL ${f}`)
    const missed = failures.filter((f) => f.startsWith('sample')).length
    const cleanRefused = failures.some((f) => f.startsWith('clean'))
    console.log(`check-style selftest: ${samples - missed} of ${samples} bad samples refused, clean sample ${cleanRefused ? 'refused' : 'passed'}`)
    process.exit(failures.length ? 1 : 0)
  }
  const { files, findings } = checkTree()
  for (const f of findings) console.error(f)
  console.log(`check-style: ${files} files, ${findings.length} findings`)
  process.exit(findings.length ? 1 : 0)
}
