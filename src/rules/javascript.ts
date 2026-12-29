import traverse from '@babel/traverse';
import type * as t from '@babel/types';
import type { Finding, Rule } from '../types.js';
import { forEachFile, lineOf } from './nextjs.js';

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

export const javascriptRules: Rule[] = [evalCall];
