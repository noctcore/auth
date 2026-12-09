/**
 * Writes a Markdown copy of every built page next to it: `dist/learn/csrf/index.html`
 * gets `dist/learn/csrf.md`, the overview gets `dist/index.md`. The copy comes from the
 * rendered page, so the code samples and tables a page imports are in it, which the
 * raw `.mdx` source does not hold. The "Copy as Markdown" control in
 * components/PageTitle.astro fetches these files, and scripts/check-build.ts fails the
 * build when one is missing or empty.
 */
import { readFileSync, writeFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import type { AstroIntegration } from 'astro';
import type { Element, Root, RootContent } from 'hast';
import { matches, select, selectAll } from 'hast-util-select';
import rehypeParse from 'rehype-parse';
import rehypeRemark from 'rehype-remark';
import remarkGfm from 'remark-gfm';
import remarkStringify from 'remark-stringify';
import { unified } from 'unified';
import { remove } from 'unist-util-remove';
import { builtPages, markdownPathFor } from './page-markdown-paths';

function text(node: Element): string {
  return node.children
    .map((child) =>
      child.type === 'text' ? child.value : child.type === 'element' ? text(child) : '',
    )
    .join('');
}

function toMarkdownPipeline(origin: string) {
  return unified()
    .use(function dropChrome() {
      return (tree: Root) => {
        // Heading anchors and the copy buttons of code blocks are page chrome.
        remove(tree, (node) => matches('.sl-anchor-link, div.copy, .sr-only', node as RootContent));
      };
    })
    .use(function codeLanguage() {
      return (tree: Root) => {
        for (const block of selectAll('.expressive-code', tree)) {
          const pre = select('pre', block);
          const code = select('code', block);
          const language = pre?.properties['dataLanguage'];

          if (code && typeof language === 'string') {
            const classes = Array.isArray(code.properties['className'])
              ? code.properties['className']
              : [];

            code.properties['className'] = [...classes, `language-${language}`];

            // One text node, a line per `.ec-line`: left to the converter, every block-level
            // line div would add its own blank line, and an empty line holds a newline of its own.
            code.children = [
              {
                type: 'text',
                value: selectAll('.ec-line', code)
                  .map((line) => text(line).replace(/\r?\n/gu, ''))
                  .join('\n'),
              },
            ];
          }
        }
      };
    })
    .use(function tabsToLists() {
      return (tree: Root) => {
        for (const tabs of selectAll('starlight-tabs', tree)) {
          const labels = selectAll('[role="tab"]', tabs).map((tab) => text(tab).trim());
          const panels = selectAll('[role="tabpanel"]', tabs);

          tabs.tagName = 'ul';
          tabs.properties = {};
          tabs.children = panels.map((panel, i) => ({
            type: 'element',
            tagName: 'li',
            properties: {},
            children: [
              {
                type: 'element',
                tagName: 'p',
                properties: {},
                children: [{ type: 'text', value: labels[i] ?? '' }],
              },
              panel,
            ],
          }));
        }
      };
    })
    .use(function absoluteLinks() {
      return (tree: Root) => {
        // A copied page is read away from the site, so a root-relative link gets the origin.
        for (const link of selectAll('a[href^="/"]', tree)) {
          link.properties['href'] = `${origin}${String(link.properties['href'])}`;
        }
      };
    })
    .use(rehypeRemark)
    .use(remarkGfm)
    .use(remarkStringify);
}

export function pageMarkdown(options: { origin: string }): AstroIntegration {
  return {
    name: 'page-markdown',
    hooks: {
      'astro:build:done': async ({ dir }) => {
        const dist = fileURLToPath(dir);
        const pipeline = toMarkdownPipeline(options.origin);
        const parse = unified().use(rehypeParse);

        for (const file of builtPages(dist)) {
          const page = parse.parse(readFileSync(file, 'utf8'));
          const title = select('h1', page);
          const description = select('meta[name="description"]', page)?.properties['content'];
          const content = select('.sl-markdown-content', page);
          const body = content
            ? pipeline.stringify(
                await pipeline.run({ type: 'root', children: content.children } satisfies Root),
              )
            : '';
          const head = [`# ${title ? text(title).trim() : 'Untitled'}`];

          if (typeof description === 'string' && description !== '') head.push(`> ${description}`);

          writeFileSync(markdownPathFor(dist, file), `${head.join('\n\n')}\n\n${body.trim()}\n`);
        }
      },
    },
  };
}
