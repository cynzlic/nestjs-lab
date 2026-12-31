import { existsSync, readFileSync, readdirSync, statSync } from 'node:fs';
import { dirname, join, relative, resolve, sep } from 'node:path';
import { fileURLToPath } from 'node:url';
import ts from 'typescript';

const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..');
const SRC = join(ROOT, 'src');
const MODULES_DIR = join(SRC, 'modules');

const ALLOWED_MODULE_DEPENDENCIES = {
  auth: ['users', 'rbac'],
  rbac: ['users'],
  users: [],
};
const COMPOSITION_ROOTS = ['app.module.ts', 'main.ts'];
const FORBIDDEN_FOLDERS = [
  'domain',
  'application',
  'infrastructure',
  'presentation',
];
const PATH_ALIASES = [
  ['@common/types', 'common/types/index.ts'],
  ['@auth/', 'modules/auth/'],
  ['@/', ''],
];

const violations = new Set();
const report = (file, message) =>
  violations.add(`${relative(ROOT, file).split(sep).join('/')}: ${message}`);

const isExcluded = (file) =>
  file.endsWith('.spec.ts') || file.split(sep).includes('testing');

function listSourceFiles(dir) {
  return readdirSync(dir).flatMap((name) => {
    const path = join(dir, name);
    if (statSync(path).isDirectory()) {
      if (FORBIDDEN_FOLDERS.includes(name)) {
        report(path, `forbidden layer folder "${name}"`);
      }
      return listSourceFiles(path);
    }
    return path.endsWith('.ts') && !isExcluded(path) ? [path] : [];
  });
}

function resolveFile(base) {
  const candidates = [base, `${base}.ts`, join(base, 'index.ts')];
  return candidates.find((path) => existsSync(path) && statSync(path).isFile());
}

function resolveImport(fromFile, specifier) {
  if (specifier.startsWith('.')) {
    return resolveFile(resolve(dirname(fromFile), specifier));
  }
  const alias = PATH_ALIASES.find(([prefix]) => specifier.startsWith(prefix));
  if (!alias) {
    return undefined;
  }
  const [prefix, target] = alias;
  return resolveFile(join(SRC, target + specifier.slice(prefix.length)));
}

function moduleOf(file) {
  const rel = relative(MODULES_DIR, file);
  if (rel.startsWith('..')) {
    return undefined;
  }
  return rel.split(sep)[0];
}

const isBarrel = (file, moduleName) =>
  file === join(MODULES_DIR, moduleName, 'index.ts');

function isTypeOnly(node) {
  if (ts.isImportDeclaration(node)) {
    const clause = node.importClause;
    if (!clause) {
      return false;
    }
    if (clause.isTypeOnly) {
      return true;
    }
    const bindings = clause.namedBindings;
    return (
      !clause.name &&
      bindings !== undefined &&
      ts.isNamedImports(bindings) &&
      bindings.elements.length > 0 &&
      bindings.elements.every((element) => element.isTypeOnly)
    );
  }
  if (ts.isExportDeclaration(node)) {
    return node.isTypeOnly;
  }
  return false;
}

function collectImports(source) {
  const imports = [];
  const visit = (node) => {
    if (
      (ts.isImportDeclaration(node) || ts.isExportDeclaration(node)) &&
      node.moduleSpecifier &&
      ts.isStringLiteral(node.moduleSpecifier)
    ) {
      imports.push({
        specifier: node.moduleSpecifier.text,
        typeOnly: isTypeOnly(node),
        dynamic: false,
      });
    }
    if (
      ts.isCallExpression(node) &&
      (node.expression.kind === ts.SyntaxKind.ImportKeyword ||
        (ts.isIdentifier(node.expression) &&
          node.expression.text === 'require'))
    ) {
      const [argument] = node.arguments;
      imports.push({
        specifier:
          argument && ts.isStringLiteral(argument)
            ? argument.text
            : '<computed>',
        typeOnly: false,
        dynamic: true,
      });
    }
    if (ts.isDecorator(node)) {
      const text = node.expression.getText(source);
      if (text.startsWith('Global(') && moduleOf(source.fileName)) {
        report(source.fileName, '@Global() is not allowed in business modules');
      }
    }
    if (ts.isIdentifier(node) && node.text === 'forwardRef') {
      report(source.fileName, 'forwardRef() is forbidden');
    }
    ts.forEachChild(node, visit);
  };
  visit(source);
  return imports;
}

function checkBarrelExports(file, source) {
  for (const statement of source.statements) {
    if (!ts.isExportDeclaration(statement)) {
      continue;
    }
    if (!statement.exportClause || !ts.isNamedExports(statement.exportClause)) {
      report(
        file,
        'public API must list its exports explicitly, not "export *"',
      );
      continue;
    }
    for (const element of statement.exportClause.elements) {
      const name = element.name.text;
      if (/(Entity|Repository)$/.test(name)) {
        report(file, `public API exports persistence type "${name}"`);
      }
    }
  }
}

const files = listSourceFiles(SRC);
const runtimeGraph = new Map();
const moduleEdges = new Set();

for (const file of files) {
  const source = ts.createSourceFile(
    file,
    readFileSync(file, 'utf8'),
    ts.ScriptTarget.Latest,
    true,
  );
  const fromModule = moduleOf(file);
  if (fromModule && isBarrel(file, fromModule)) {
    checkBarrelExports(file, source);
  }
  const runtimeTargets = [];

  for (const { specifier, typeOnly, dynamic } of collectImports(source)) {
    const target = resolveImport(file, specifier);
    if (!target) {
      continue;
    }
    const toModule = moduleOf(target);
    if (dynamic && toModule && toModule !== fromModule) {
      report(file, `dynamic import of another module "${specifier}"`);
    }
    if (!typeOnly) {
      runtimeTargets.push(target);
    }
    if (!toModule || toModule === fromModule) {
      continue;
    }
    if (!isBarrel(target, toModule)) {
      report(file, `deep import into module "${toModule}" via "${specifier}"`);
    }
    if (!fromModule) {
      const relPath = relative(SRC, file);
      if (!COMPOSITION_ROOTS.includes(relPath)) {
        report(
          file,
          `infrastructure code must not depend on module "${toModule}"`,
        );
      }
      continue;
    }
    moduleEdges.add(`${fromModule}->${toModule}`);
    if (!(ALLOWED_MODULE_DEPENDENCIES[fromModule] ?? []).includes(toModule)) {
      report(
        file,
        `module dependency ${fromModule} -> ${toModule} is not allowed`,
      );
    }
  }
  runtimeGraph.set(file, runtimeTargets);
}

for (const name of readdirSync(MODULES_DIR)) {
  if (!(name in ALLOWED_MODULE_DEPENDENCIES)) {
    report(
      join(MODULES_DIR, name),
      'module is missing from ALLOWED_MODULE_DEPENDENCIES',
    );
  }
  if (!existsSync(join(MODULES_DIR, name, 'index.ts'))) {
    report(join(MODULES_DIR, name), 'module has no public index.ts');
  }
}

const state = new Map();
const stack = [];
const reportedCycles = new Set();
function findCycles(file) {
  state.set(file, 'visiting');
  stack.push(file);
  for (const next of runtimeGraph.get(file) ?? []) {
    if (!runtimeGraph.has(next)) {
      continue;
    }
    if (state.get(next) === 'visiting') {
      const cycle = stack
        .slice(stack.indexOf(next))
        .map((path) => relative(SRC, path));
      const key = [...cycle].sort().join('|');
      if (!reportedCycles.has(key)) {
        reportedCycles.add(key);
        report(
          next,
          `runtime import cycle: ${[...cycle, cycle[0]].join(' -> ')}`,
        );
      }
    } else if (!state.has(next)) {
      findCycles(next);
    }
  }
  stack.pop();
  state.set(file, 'done');
}
for (const file of runtimeGraph.keys()) {
  if (!state.has(file)) {
    findCycles(file);
  }
}

console.log(
  `Module dependencies: ${[...moduleEdges].sort().join(', ') || 'none'}`,
);
if (violations.size > 0) {
  console.error(`\n${violations.size} architecture violation(s):`);
  for (const violation of violations) {
    console.error(`  - ${violation}`);
  }
  process.exit(1);
}
console.log(`Architecture check passed (${files.length} files).`);
