# Third-party notices

Third-party code that is **copied into this repository** (vendored) rather than installed through `pnpm`. Installed dependencies are recorded in `pnpm-lock.yaml` and keep their own license files in their packages; they are not repeated here.

| Path                        | Component                         | Version | License | Upstream                                                                          | SHA-256 of the file in this repository                             |
| --------------------------- | --------------------------------- | ------- | ------- | --------------------------------------------------------------------------------- | ------------------------------------------------------------------ |
| `site/vendor/qrcode.min.js` | qrcode-generator (Kazuhiko Arase) | 2.0.4   | MIT     | npm `qrcode-generator@2.0.4`, <https://github.com/kazuhikoarase/qrcode-generator> | `1d718bfcdf68d185427ac80a2c2f6eafa3a208e304594b4635b555e3356ee005` |

## `site/vendor/qrcode.min.js`

- **Added in:** #381 (`dfbf2ae`). Used by `site/index.html` to draw the cross-device QR code.
- **Provenance:** the file header reads `qrcode-generator v2.0.4 (MIT) - Kazuhiko Arase`. The same version is in `pnpm-lock.yaml` (as a dependency of `qrcode.react@4.2.0`). The vendored file is a minified build; it is **not byte-identical** to `dist/qrcode.js` of the npm package, and how it was minified is not recorded. Checked 2026-12-12.
- **License notice:** upstream `dist/qrcode.js` states "Licensed under the MIT license: http://www.opensource.org/licenses/mit-license.php"; the npm package declares `"license": "MIT"`. The MIT license requires keeping the copyright and permission notice with copies: the one-line header in the minified file is kept; the copyright line below is taken from the header of upstream `dist/qrcode.js`, the permission text is the standard MIT text:

  > Copyright (c) 2009 Kazuhiko Arase
  >
  > Permission is hereby granted, free of charge, to any person obtaining a copy of this software and associated documentation files (the "Software"), to deal in the Software without restriction, including without limitation the rights to use, copy, modify, merge, publish, distribute, sublicense, and/or sell copies of the Software, and to permit persons to whom the Software is furnished to do so, subject to the following conditions:
  >
  > The above copyright notice and this permission notice shall be included in all copies or substantial portions of the Software.
  >
  > THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.

- **Trademark notice from upstream:** "The word 'QR Code' is registered trademark of DENSO WAVE INCORPORATED".
- **Update / ownership:** replace the file only together with this table (new version and hash). Preferred long-term: build it from the locked npm package instead of a hand-copied file, so the hash can be reproduced.
