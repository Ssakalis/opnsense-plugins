# Documentation site

This directory contains a static generator for the [community plugin collection](../README.md). It builds German and English start pages, the operator manuals, [package repository instructions](../distribution/README.md), [build automation](../ci/README.md) and [compatibility checks](../ci/Compatibility.md). The language links open the corresponding start page. The navigation labels identify guides written in a different language.

## Offline build

From the repository root, use Python 3.10 or later. The build and Python tests use the standard library only. Pick a new or empty output directory.

```sh
python3 -B -m unittest discover -s site -p 'test_*.py' -v
python3 -B site/build.py work/docs
```

Open `work/docs/index.html` for German or `work/docs/en.html` for English. All assets use relative paths. Search runs locally, including from disk. Press `/` to focus the search field and Escape to clear it. Guides, navigation and tables of contents work without JavaScript.

For the additional interaction tests, use Node 20 or later with jsdom 26.1.0 from the plugin test environment. Set `NODE_PATH` to that installation's `node_modules` directory if it is outside this checkout.

```sh
node --test site/search.test.cjs
```

## Adding a guide

Add only reviewed public documents to the `PAGES` list in `site/build.py`. Give each page a unique output stem, primary language and short navigation label. The source must be a regular file. The build rejects missing files, symlinks and non-empty output directories. No package artifacts or environment variables are collected.

The renderer supports headings, paragraphs, lists, pipe tables, fenced code, inline code, bold text and links. Start each Markdown file with one top-level heading. Link to other published guides using relative paths, including the file name. Use explicit HTTPS links for external references. Unsupported markup is displayed as text. Raw HTML is escaped. Links to files outside the public list cannot read or copy files.

## Publication

Review the complete output before enabling a public deployment. Publish only the generated directory on a dedicated static origin or GitHub Pages. Use HTTPS and set `X-Content-Type-Options` to `nosniff` where supported. No server-side application, persistent browser storage or external assets are needed.

The offline generator labels the source version from the Makefile and leaves Stable availability unchecked. The [GitHub Pages workflow](../ci/README.md#signed-package-channels-on-github-pages) builds the complete site with the independently selected and verified package feeds. It labels Stable using the version in the selected signed manifest or displays a disabled channel for `off`. Deploying with both channels set to `off` removes both feeds. Keep private signing keys and runner data outside the site. Follow the [distribution guide](../distribution/README.md) to verify a key and opt in to one channel.
