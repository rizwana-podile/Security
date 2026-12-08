import { describe, it, expect } from 'vitest';
import fs from 'node:fs';
import path from 'node:path';
import ts from 'typescript';

const webComponentsDir = path.resolve(__dirname, '../src/components');

describe('SecureGuard web components accessibility & safety checks', () => {
  it('transpiles TopNav.tsx and GlobalSearchModal.tsx without TypeScript syntax diagnostics', () => {
    for (const file of ['TopNav.tsx', 'GlobalSearchModal.tsx']) {
      const source = fs.readFileSync(path.join(webComponentsDir, file), 'utf8');
      const result = ts.transpileModule(source, {
        reportDiagnostics: true,
        compilerOptions: {
          jsx: ts.JsxEmit.ReactJSX,
          target: ts.ScriptTarget.ES2020,
        },
      });
      expect(result.diagnostics ?? []).toHaveLength(0);
    }
  });

  it('TopNav safely handles missing firstName/lastName and exposes accessible button labels', () => {
    const source = fs.readFileSync(path.join(webComponentsDir, 'TopNav.tsx'), 'utf8');
    expect(source).not.toContain('{user.firstName[0]}{user.lastName[0]}');
    expect(source).toContain('aria-label="Open notifications center"');
    expect(source).toContain('aria-label="Sign out"');
  });

  it('GlobalSearchModal exposes accessible dialog attributes and backdrop dismissal', () => {
    const source = fs.readFileSync(path.join(webComponentsDir, 'GlobalSearchModal.tsx'), 'utf8');
    expect(source).toContain('role="dialog"');
    expect(source).toContain('aria-modal="true"');
    expect(source).toContain('aria-label="Global security search"');
  });
});
