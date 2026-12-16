JX Forensics product site

This directory is the static source for https://jx-forensics.pages.dev/.
Serve the directory as-is. There is no build step:

    python3 -m http.server 8000 --directory site

index.html holds the layout and the download links. site.js holds the
Arabic and English copy; terms.html contains the two terms translations.
The four download URLs point to the latest GitHub release. Update the displayed
version and check the capability copy when a new release ships. The screenshots
are illustrative, not live data. The Cloudflare Pages deployment is separate
from pushing this repository.
