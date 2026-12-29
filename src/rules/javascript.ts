import traverse, { type NodePath } from '@babel/traverse';
import type * as t from '@babel/types';
import type { Finding, Rule } from '../types.js';
import { calleeName, forEachFile, lineOf } from './nextjs.js';

/** Text that is written out in the code, so nobody can change it. */
const isFixedText = (n: t.Node | null | undefined) =>
  n?.type === 'StringLiteral' || (n?.type === 'TemplateLiteral' && n.expressions.length === 0);

const evalCall: Rule = {
  id: 'javascript/eval',
  severity: 'high',
  description: 'eval() and new Function() on text that is not fixed.',
  run(ctx) {
    const out: Finding[] = [];
    forEachFile(ctx, (file, ast) => {
      const report = (name: string, node: t.Node) => out.push({
        ruleId: 'javascript/eval', severity: 'high', file: file.path, line: lineOf(node),
        message: `${name} runs any code that is in its text.`,
        fix: 'Use JSON.parse for data, or an object with the allowed actions.',
      });
      traverse(ast, {
        CallExpression(p) {
          const { callee, arguments: args } = p.node;
          if (callee.type !== 'Identifier' || callee.name !== 'eval' || p.scope.hasBinding('eval', true)) return;
          if (args.length > 0 && !isFixedText(args[0])) report('eval()', p.node);
        },
        NewExpression(p) {
          const { callee, arguments: args } = p.node;
          if (callee.type !== 'Identifier' || callee.name !== 'Function' || p.scope.hasBinding('Function', true)) return;
          if (args.some(arg => !isFixedText(arg))) report('new Function()', p.node);
        },
      });
    });
    return out;
  },
};

const isChildProcess = (n: t.Node | null | undefined) => n?.type === 'StringLiteral' && /^(node:)?child_process$/.test(n.value);
const isRequired = (n: t.Node | null | undefined) =>
  n?.type === 'CallExpression' && n.callee.type === 'Identifier' && n.callee.name === 'require' && isChildProcess(n.arguments[0]);

/** Whether a name in this file is `exec` or `execSync` of child_process, also through promisify(). */
function isExec(p: NodePath, name: string): boolean {
  const from = p.scope.getBinding(name)?.path;
  if (!from) return false;
  if (from.isImportSpecifier()) {
    const { imported } = from.node;
    return isChildProcess((from.parent as t.ImportDeclaration).source) && /^exec(Sync)?$/.test(imported.type === 'Identifier' ? imported.name : imported.value);
  }
  if (!from.isVariableDeclarator()) return false;
  const { id, init } = from.node;
  if (id.type === 'ObjectPattern' && isRequired(init)) {
    return id.properties.some(q => q.type === 'ObjectProperty' && q.value.type === 'Identifier' && q.value.name === name && q.key.type === 'Identifier' && /^exec(Sync)?$/.test(q.key.name));
  }
  if (init?.type !== 'CallExpression' || calleeName(init.callee) !== 'promisify') return false;
  const wrapped = init.arguments[0];
  if (wrapped?.type === 'Identifier') return wrapped.name !== name && isExec(from, wrapped.name);
  return wrapped?.type === 'MemberExpression' && isExecOf(from, wrapped);
}

/** `cp.exec`, where `cp` is the whole module. */
function isExecOf(p: NodePath, n: t.MemberExpression): boolean {
  if (n.object.type !== 'Identifier' || !/^exec(Sync)?$/.test(calleeName(n) ?? '')) return false;
  const from = p.scope.getBinding(n.object.name)?.path;
  if (from?.isImportNamespaceSpecifier() || from?.isImportDefaultSpecifier()) return isChildProcess((from.parent as t.ImportDeclaration).source);
  return !!from?.isVariableDeclarator() && isRequired(from.node.init);
}

/** A command with something pasted into it. */
const isPasted = (n: t.Node | undefined): boolean =>
  (n?.type === 'TemplateLiteral' && n.expressions.length > 0) ||
  (n?.type === 'BinaryExpression' && n.operator === '+' && [n.left, n.right].some(side => !isFixedText(side) && (side.type !== 'BinaryExpression' || isPasted(side))));

const shellCommand: Rule = {
  id: 'javascript/shell-injection',
  severity: 'high',
  description: 'exec() and execSync() of child_process with values pasted into the command.',
  run(ctx) {
    const out: Finding[] = [];
    forEachFile(ctx, (file, ast) => {
      traverse(ast, {
        CallExpression(p) {
          const { callee, arguments: args } = p.node;
          if (!isPasted(args[0])) return;
          if (callee.type === 'Identifier' ? !isExec(p, callee.name) : callee.type !== 'MemberExpression' || !isExecOf(p, callee)) return;
          out.push({
            ruleId: 'javascript/shell-injection', severity: 'high', file: file.path, line: lineOf(p.node),
            message: 'The command runs in a shell, so a pasted value can add commands of its own.',
            fix: 'Use execFile("git", ["log", branch]), which takes the values as a list and starts no shell.',
          });
        },
      });
    });
    return out;
  },
};

export const javascriptRules: Rule[] = [evalCall, shellCommand];
