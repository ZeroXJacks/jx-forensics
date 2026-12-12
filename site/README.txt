JX Forensics — product site
===========================

Static HTML, CSS and one small JavaScript file. No framework, no build step,
no network calls. Open it from disk or serve it from anywhere.

Files
-----
  index.html          structure and data-t keys only, no copy
  site.css            tokens copied from the application (direction A), layout
  site.js             the string table (ar + en), the language switch, link wiring
  assets/screens/     three application screens plus one record-panel crop
  README.txt          this file

Open it
-------
  Double-click index.html, or drag it into a browser. It also works served:
      python3 -m http.server 8000     then open http://localhost:8000
  JavaScript must load, because the language switch and the copy come from
  site.js. Nothing else is required.

Language
--------
  The switch in the header flips Arabic (RTL) and English (LTR) on the same
  markup: no second page, no duplicated layout. A link can force a language:
      index.html?lang=en        index.html?lang=ar
  The choice is remembered in localStorage and the URL is updated to match.

One string table
----------------
  Every visible string is in site.js, under STR.ar and STR.en, keyed the same
  in both. index.html carries only data-t="key" attributes, so changing wording
  never touches layout, and adding a third language is a data change.

Where the download links live
-----------------------------
  Top of site.js:

    var REPO_URL        = "https://github.com/zeroxjacks/jx-forensics";
    var REPO_LIVE       = false;
    var WIN_TRIMMED_URL = "...";   the trimmed single-file Windows build
    var WIN_SPLIT_URLS  = [...];   part00, part01, part02 of the split build
    var WIN_CLI_URL     = "...";   the CLI package
    var FREE_ZIP_URL    = "...";   the site's own archive, last-resort fallback

  What the big button points at:
    REPO_LIVE = true   -> REPO_URL, and the label drops the Windows qualifier
    REPO_LIVE = false  -> WIN_TRIMMED_URL, labelled "the free edition (Windows)"
    neither set        -> the button disables itself and says so
  The two secondary links under the button (split parts, CLI) are wired from
  WIN_SPLIT_URLS and WIN_CLI_URL and hide nothing when they are empty.

  The note under the button follows the same switch: with REPO_LIVE = true it
  says the download comes from the GitHub repository and that the source needs
  a build toolchain. The binaries below it carry their own line, that they are
  unsigned and that Windows shows a SmartScreen warning on first run.

The price placeholder
---------------------
  The paid edition shows a dashed chip instead of a price, and the buy button
  is a disabled button, not a link. To set a real price: change "e.paid.ph" in
  both languages in site.js, then replace the disabled buy button in index.html
  with a link to the purchase page.

The editions
------------
  Free: MFT scan, single-file recovery, the CLI, both languages, three themes.
  Paid: journal-based path reconstruction, Volume Shadow Copy recovery,
  signature carving, batch recovery, audit-log report. The first four carry an
  "in build" badge because they are still being built; the audit-log report is
  ready. When one ships, delete its <span class="bdg build"> in index.html.

The screenshots
---------------
  Three screens from the application (source, results, extraction) plus one
  crop of the record panel used in the verdict section. The data inside them is
  illustrative, case 2026-0412; there is no real case behind it. They are shown
  in Arabic on both language versions because the product is Arabic-first and
  every screen also ships in English.

Colours and type
----------------
  site.css :root holds the same tokens the application uses (direction A:
  paper #F2EEE4, raised #FBF9F4, hairlines #DCD5C6 / #C7BFAE, ink #16130D,
  ok #2F6B4F, warn #8A5A0B, danger #A8322A, spot #1E5E52). Headings use Noto
  Naskh Arabic in Arabic and the UI sans in English; data uses DejaVu Sans Mono.
  Fonts are referenced by family name only, so the page renders with whatever
  the visitor has installed and falls back to the system sans otherwise.

Notes
-----
  - Latin values, versions, timestamps and paths are always their own LTR run
    (class "mono", dir="ltr"), so they never reorder inside Arabic text.
  - Arabic text never carries letter-spacing; tracking belongs to the Latin
    labels only.
  - The page is light only. The application ships light, dark and high
    contrast; the site stays on the paper theme so it reads as the product's
    default face rather than as a second theme.
